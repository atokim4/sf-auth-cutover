<?php
// config/forrest.php
return [
    'authentication' => 'UserPassword', // @expect oauth-password
    'credentials' => [
        'consumerKey' => env('SF_CONSUMER_KEY'),
        'consumerSecret' => env('SF_CONSUMER_SECRET'),
        'username' => env('SF_USERNAME'),
        'password' => env('SF_PASSWORD'),
        'loginURL' => env('SF_LOGIN_URL'),
    ],
];
