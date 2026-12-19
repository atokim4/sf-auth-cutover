<?php
require_once 'soapclient/SforcePartnerClient.php';

$client = new SforcePartnerClient();
$client->createConnection('partner.wsdl.xml');
$client->login(getenv('SF_USER'), getenv('SF_PASS') . getenv('SF_TOKEN')); // @expect soap-login
