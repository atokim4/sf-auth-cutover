import com.sforce.soap.partner.Connector;
import com.sforce.soap.partner.PartnerConnection;
import com.sforce.ws.ConnectorConfig;

public class WscLogin {
    public static PartnerConnection connect(String user, String pass) throws Exception {
        ConnectorConfig config = new ConnectorConfig();
        config.setUsername(user);
        config.setPassword(pass);
        config.setAuthEndpoint("https://login.salesforce.com/services/Soap/u/62.0");
        return Connector.newConnection(config); // @expect soap-login
    }
}
