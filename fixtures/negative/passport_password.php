<?php
// Laravel Passport: our own API, not Salesforce
$response = Http::asForm()->post('https://api.example.org/oauth/token', [
    'grant_type' => 'password',
    'client_id' => 'client-id',
    'client_secret' => 'client-secret',
    'username' => 'taylor@laravel.com',
    'password' => 'my-password',
]);
