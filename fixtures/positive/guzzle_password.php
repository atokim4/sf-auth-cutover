<?php
use GuzzleHttp\Client;

function sfToken(Client $http): array
{
    $res = $http->post('https://login.salesforce.com/services/oauth2/token', [
        'form_params' => [
            'grant_type' => 'password', // @expect oauth-password
            'client_id' => env('SF_CLIENT_ID'),
            'client_secret' => env('SF_CLIENT_SECRET'),
            'username' => env('SF_USERNAME'),
            'password' => env('SF_PASSWORD'),
        ],
    ]);
    return json_decode((string) $res->getBody(), true);
}
