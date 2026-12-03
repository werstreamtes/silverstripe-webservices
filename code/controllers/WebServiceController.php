<?php
/**
 * Controller designed to wrap around calls to defined services
 *
 * To call a service, use jsonservice/servicename/methodname
 *
 * @author marcus@silverstripe.com.au
 * @license BSD License http://silverstripe.org/bsd-license/
 */

namespace nyeholt {

    use Exception;
    use ReflectionMethod;
    use ReflectionObject;
    use ReflectionParameter;
    use SilverStripe\Control\Controller;
    use SilverStripe\Control\HTTPRequest;
    use SilverStripe\Control\HTTPResponse;
    use SilverStripe\Control\HTTPResponse_Exception;
    use SilverStripe\Core\ClassInfo;
    use SilverStripe\Core\Convert;
    use SilverStripe\Core\Injector\Injector;
    use SilverStripe\ORM\DataObject;
    use SilverStripe\Security\Permission;
    use SilverStripe\Security\Security;

    class WebServiceController extends Controller
    {
        /**
         * List of object -> json converter classes
         *
         * @var array
         */
        protected $converters = array();

        protected $format = 'json';

        private static $dependencies = array(
            'webserviceAuthenticator' => '%$nyeholt\WebserviceAuthenticator',
            'injector' => '%$SilverStripe\Core\Injector\Injector',
        );

        /**
         * @var WebserviceAuthenticator
         */
        public $webserviceAuthenticator;

        /**
         * @var Injector
         */
        public $injector;

        public function init()
        {

            $this->baseInitCalled = true;

            $this->converters['json'] = array(
                'dataobject' => new DataObjectJsonConverter(),
                'dataobjectset' => new DataObjectSetJsonConverter(),
                'datalist' => new DataObjectSetJsonConverter(),
                'arraylist' => new DataObjectSetJsonConverter(),
                'array' => new ArrayJsonConverter(),
                'scalaritem' => new ScalarJsonConverter(),
                'stdclass' => new ScalarJsonConverter(),
                'finalconverter' => new FinalJsonConverter()
            );

            $this->converters['xml'] = array(
                'dataobject' => new DataObjectXmlConverter(),
                'dataobjectset' => new DataObjectSetXmlConverter(),
                'datalist' => new DataObjectSetXmlConverter(),
                'arraylist' => new DataObjectSetXmlConverter(),
                'array' => new ArrayXmlConverter(),
                'scalaritem' => new ScalarXmlConverter(),
                'stdclass' => new ScalarXmlConverter(),
                'finalconverter' => new FinalXmlConverter()
            );

            if (strpos($this->request->getURL(), 'xmlservice') === 0) {
                $this->format = 'xml';
            }
        }

        public function handleRequest(HTTPRequest $request): HTTPResponse 
        {

            try {

                $this->beforeHandleRequest($request);

                $auth = $this->webserviceAuthenticator->authenticate($request);

                if (!$auth) {
                    throw new WebServiceException(403, 'User not found');
                }

                $this->urlParams = $request->allParams();

                if ($this->getResponse()->isFinished()) {
                    $this->enableCors();
                    $this->afterHandleRequest();
                    return $this->getResponse();
                }

                $response = $this->handleService($request);
                $this->prepareResponse($response);
                if (self::curr() !== null) {
                    $this->afterHandleRequest();
                }

                if ($this->response instanceof HTTPResponse) {
                    $this->response->addHeader('Content-Type', 'application/' . $this->format);
                    $this->response->setStatusCode(200);
                }

                $this->enableCors();
                return $this->getResponse();

            } catch (WebServiceException $exception) {
                $this->response = new HTTPResponse();
                $this->response->setStatusCode($exception->status);
                $this->response->setBody($this->ajaxResponse($exception->getMessage(), $exception->status));
            } catch (HTTPResponse_Exception $e) {
                $this->response = $e->getResponse();
                $this->response->setBody($this->ajaxResponse($e->getMessage(), $e->getCode()));
            } catch (Exception $exception) {
                $code = 500;
                // check type explicitly in case the Restricted Objects module isn't installed
                if (class_exists('PermissionDeniedException') && $exception instanceof PermissionDeniedException) {
                    $code = 403;
                }

                $this->response = new HTTPResponse();
                $this->response->setStatusCode($code);
                $this->response->setBody($this->ajaxResponse($exception->getMessage(), $code));
            }

            $this->enableCors();
            return $this->response;
        }

        /**
         * Calls to webservices are routed through here and converted
         * from url params to method calls.
         *
         * @return mixed
         */
        public function handleService()
        {
            $service = ucfirst($this->request->param('Service')) . 'Service';
            $method = $this->request->param('Method');

            $body = $this->request->getBody();
            $requestType = strlen($body) > 0 ? 'POST' : $this->request->httpMethod(); // (count($this->request->postVars()) > 0 ? 'POST' : 'GET');

            $svc = $this->injector->get($service);

            $response = '';

            if ($svc && ($svc instanceof WebServiceable || method_exists($svc, 'webEnabledMethods'))) {
                // always allow the 'OPTIONS' requests
                if ($requestType == 'OPTIONS') {
                    $this->response->setStatusCode(204);
                    return $this->response;
                }

                $allowedMethods = array();
                if (method_exists($svc, 'webEnabledMethods')) {
                    $allowedMethods = $svc->webEnabledMethods();
                }

                // if we have a list of methods, lets use those to restrict
                if (count($allowedMethods)) {
                    $this->checkMethods($method, $allowedMethods, $requestType);
                } else {
                    // we only allow 'read only' requests so we wrap everything
                    // in a readonly transaction so that any database request
                    // disallows write() calls
                    // @TODO
                }

                if (!Security::getCurrentUser()) {
                    // require service to explicitly state that the method is allowed
                    if (method_exists($svc, 'publicWebMethods')) {
                        $publicMethods = $svc->publicWebMethods();
                        if (!isset($publicMethods[$method])) {
                            throw new WebServiceException(403, "Public method $method not allowed");
                        }
                    } else {
                        throw new WebServiceException(403, "Method $method not allowed; no public methods defined");
                    }
                }

                $refObj = new ReflectionObject($svc);
                $refMeth = $refObj->getMethod($method ?? '');
                if ($refMeth) {

                    $allArgs = $this->getRequestArgs($requestType);

                    $refParams = $refMeth->getParameters();
                    $params = array();

                    foreach ($refParams as $refParm) {
                        $paramClass = $refParm->getType() && !$refParm->getType()->isBuiltin()
                            ? new \ReflectionClass($refParm->getType()->getName())
                            : null;
                        // if we're after a dataobject, we'll try and find one using
                        // this name with ID and Type parameters
                        if ($paramClass && ($paramClass->getName() == 'DataObject' || $paramClass->isSubclassOf('DataObject'))) {
                            $idArg = $refParm->getName() . 'ID';
                            $typeArg = $refParm->getName() . 'Type';

                            if (isset($allArgs[$idArg]) && isset($allArgs[$typeArg]) && class_exists($allArgs[$typeArg])) {
                                $object = null;
                                if (class_exists('DataService')) {
                                    $object = $this->injector->DataService->byId($allArgs[$typeArg], $allArgs[$idArg]);
                                } else {
                                    $object = DataObject::get_by_id($allArgs[$typeArg], $allArgs[$idArg]);
                                    if (!$object->canView()) {
                                        $object = null;
                                    }
                                }
                                if ($object) {
                                    $params[$refParm->getName()] = $object;
                                }
                            } else {
                                $params[$refParm->getName()] = null;
                            }
                        } else if (isset($allArgs[$refParm->getName()])) {
                            $params[$refParm->getName()] = $allArgs[$refParm->getName()];
                        } else if ($refParm->getName() == 'file' && $requestType == 'POST') {
                            // special case of a binary file upload
                            $params['file'] = $body;
                        } else if ($refParm->isOptional()) {
                            $params[$refParm->getName()] = $refParm->getDefaultValue();
                        } else {
                            throw new WebServiceException(500, "Service method $method expects parameter " . $refParm->getName());
                        }
                    }

                    $return = $refMeth->invokeArgs($svc, $params);

                    $responseItem = $this->convertResponse($return);

                    $response = $this->converters[$this->format]['finalconverter']->convert($responseItem);
                }
            }

            $this->response->setBody($response);
            return $this->response;
        }

        /**
         * Process a request URL + body to get all parameters for a request
         *
         * @param string $requestType
         * @return array
         */
        protected function getRequestArgs($requestType = 'GET')
        {
            if ($requestType == 'GET') {
                $allArgs = $this->request->getVars();
            } else {
                $allArgs = $this->request->postVars();
            }

            unset($allArgs['url']);

            $contentType = strtolower($this->request->getHeader('Content-Type'));

            if (strpos($contentType, 'application/json') !== false && !count($allArgs) && strlen($this->request->getBody())) {
                // decode the body to a params array
                $bodyParams = json_decode($this->request->getBody(), true);
                if (isset($bodyParams['params'])) {
                    $allArgs = $bodyParams['params'];
                } else {
                    $allArgs = $bodyParams;
                }
            }

            // see if there's any other URL bits to chew up
            $remaining = $this->request->remaining();
            $bits = explode('/', $remaining);

            for ($i = 0, $c = count($bits); $i < $c;) {
                $key = $bits[$i];
                $val = isset($bits[$i + 1]) ? $bits[$i + 1] : null;
                if ($val && !isset($allArgs[$key])) {
                    $allArgs[$key] = $val;
                }
                $i += 2;
            }

            return $allArgs;
        }

        /**
         * Check the allowed methods for access rights
         *
         * @param array $allowedMethods
         * @throws WebServiceException
         */
        protected function checkMethods($method, $allowedMethods, $requestType)
        {
            if (!isset($allowedMethods[$method])) {
                throw new WebServiceException(403, "You do not have permission to $method");
            }

            $info = $allowedMethods[$method];
            $allowedType = $info;
            if (is_array($info)) {
                $allowedType = isset($info['type']) ? $info['type'] : '';

                if (isset($info['perm'])) {
                    if (!Permission::check($info['perm'])) {
                        throw new WebServiceException(403, "You do not have permission to $method");
                    }
                }
            }

            // otherwise it might be the wrong request type
            if ($requestType != $allowedType) {
                throw new WebServiceException(405, "$method does not support $requestType");
            }
        }

        /**
         * Converts the given object to something appropriate for a response
         */
        public function convertResponse($return)
        {
            if (is_object($return)) {
                $cls = strtolower(get_class($return));
            } else if (is_array($return)) {
                $cls = 'array';
            } else {
                $cls = 'scalaritem';
            }

            if (isset($this->converters[$this->format][$cls])) {
                return $this->converters[$this->format][$cls]->convert($return, $this);
            }

            // otherwise, check the hierarchy if the class actually exists
            if (class_exists($cls)) {
                $hierarchy = array_reverse(array_keys(ClassInfo::ancestry($cls)));
                foreach ($hierarchy as $cls) {
                    if (isset($this->converters[$this->format][$cls])) {
                        return $this->converters[$this->format][$cls]->convert($return, $this);
                    }
                }
            }

            return $return;
        }

        /**
         * Indicate whether public users can access web services in general
         *
         * @param boolean $value
         */
        public static function set_allow_public($value)
        {
            self::$allow_public_access = $value;
        }

        protected function ajaxResponse($message, $status)
        {
            return json_encode(array(
                'message' => $message,
                'status' => $status,
            ), 0);
        }

        protected function enableCors() : void
        {
            if ($this->response && $this->response instanceof HTTPResponse) {
                $this->response->addHeader('Access-Control-Allow-Origin', '*');
                $this->response->addHeader('Access-Control-Allow-Headers', 'Content-Type, Authorization, AppVersion, AppBuild');
                $this->response->addHeader('Access-Control-Allow-Methods', 'GET, POST, PUT, DELETE, OPTIONS');
                // Allow preflight requests to be cached for 1 day, Chromium > v76 caps at 2 hours.
                // see: https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Access-Control-Max-Age#directives
                $this->response->addHeader('Access-Control-Max-Age', '86400');
            }
        }
    }

    class WebServiceException extends Exception
    {
        public $status;

        public function __construct($status = 403, $message = '', $code = 0, $previous = null)
        {
            $this->status = $status;
            parent::__construct($message, $code, $previous);
        }
    }

    class ScalarJsonConverter
    {
        public function convert($value)
        {
            return json_encode($value, 0);
        }
    }

    class ScalarXmlConverter
    {
        public function convert($value)
        {
            return '<value>' . Convert::raw2xml($value) . '</value>';
        }
    }

    class FinalJsonConverter
    {
        public function convert($value)
        {
            $return = '{"response": ' . $value . '}';
            return $return;
        }
    }

    class FinalXmlConverter
    {
        public function convert($value)
        {
            $return = "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n" . '<response>' . $value . '</response>';
            return $return;
        }
    }

}
