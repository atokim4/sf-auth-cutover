import okhttp3.FormBody;
import okhttp3.Request;

public class OkHttpPassword {
    static final String TOKEN_URL = "https://login.salesforce.com/services/oauth2/token";

    Request build(String id, String secret, String user, String pass) {
        FormBody body = new FormBody.Builder()
            .add("grant_type", "password") // @expect oauth-password
            .add("client_id", id)
            .add("client_secret", secret)
            .add("username", user)
            .add("password", pass)
            .build();
        return new Request.Builder().url(TOKEN_URL).post(body).build();
    }
}
