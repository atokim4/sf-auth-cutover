// Look-alike: Microsoft Entra External ID native auth also sends grant_type=password.
// The file talks to Salesforce elsewhere (client credentials, in another class), far from the grant.
using System.Net;

static class Fixtures
{
    public static Dictionary<string, string> CrmConfig() => new()
    {
        ["Salesforce:LoginUrl"] = "https://crm.example.com",
        ["Salesforce:ClientId"] = "test-integration",
    };
}
















































static class SignUpChecks
{
    public static bool SentPassword(StubHandler handler) =>
        handler.Requests[9].Body.Contains("grant_type=password") &&
        handler.Requests[9].Uri.Contains("/oauth2/v2.0/token");
}
