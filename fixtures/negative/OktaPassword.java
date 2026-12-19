import okhttp3.FormBody;

public class OktaPassword {
    // previously Salesforce; this is Okta now
    static final String TOKEN_URL = "https://dev-1.okta.com/oauth2/default/v1/token";
    FormBody body(String u, String p) {
        return new FormBody.Builder().add("grant_type", "password").add("username", u).add("password", p).build();
    }
}
