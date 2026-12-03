<?php
/**
 * Adds token-based access for users.
 *
 * @author marcus@silverstripe.com.au
 * @license BSD License http://silverstripe.org/bsd-license/
 */

namespace nyeholt {

    use SilverStripe\Control\Controller;
    use SilverStripe\Control\HTTPRequest;
    use SilverStripe\Core\Injector\Injector;
    use SilverStripe\Forms\FieldList;
    use SilverStripe\Forms\ReadonlyField;
    use SilverStripe\Core\Extension;
    use SilverStripe\Security\RandomGenerator;

    class TokenAccessible extends Extension
    {

        private $authToken = null;

        private static $db = array(
            'Active' => 'Boolean',
            'Token' => 'Varchar(128)',
            'AuthPrivateKey' => 'Varchar(128)',
            'RegenerateTokens' => 'Boolean',
        );

        public function onBeforeWrite()
        {
            if (!$this->owner->Token || !$this->owner->AuthPrivateKey) {
                $this->owner->RegenerateTokens = true;
            }

            if ($this->owner->RegenerateTokens) {
                $this->owner->RegenerateTokens = false;
                $this->generateTokens();
            }
        }

        public function updateCMSFields(FieldList $fields)
        {
            parent::updateCMSFields($fields);

            $token = $this->userToken();

            if (!$token) {
                $token = "This user token can no longer be displayed - if you do not know this value, regenerate tokens by selecting Regenerate below";
            } else {
                $token = $this->owner->ID . ':' . $token;
            }

            $readOnly = ReadonlyField::create('DisplayToken', 'Token', $token);
            $fields->addFieldToTab('Root.Main', $readOnly, 'AuthPrivateKey');

            $field = $fields->dataFieldByName('AuthPrivateKey');
            $fields->replaceField('AuthPrivateKey', $field->performReadonlyTransformation());

            $fields->removeByName('Token');
        }

        public function onAfterWrite()
        {
            // Silverstripe 6 only registers the HTTPRequest service while handling an HTTP
            // request; sake (CLI) has none, so Member writes from tasks must not fail here.
            $request = Controller::curr()?->getRequest();
            if ($this->authToken && $request && $request->hasSession()) {
                // store the new token so it can be displayed later
                $request->getSession()->set('member_auth_token_' . $this->owner->ID, $this->authToken);
            }
        }

        /**
         * Generate and store the authentication tokens required
         *
         * @TODO Rework this, it's not really any better than storing text passwords
         */
        public function generateTokens()
        {
            $generator = new RandomGenerator();
            $token = $generator->randomToken('sha1');
            $this->owner->Token = $this->owner->encryptWithUserSettings($token);

            $this->authToken = $token;


            $authToken = $generator->randomToken('whirlpool');
            $this->owner->AuthPrivateKey = $authToken;
        }

        public function userToken()
        {
            $request = Injector::inst()->get(HTTPRequest::class);
            return $request->getSession()->get('member_auth_token_' . $this->owner->ID);
        }

    }

}
