import com.sforce.soap.partner.Connector;
import com.sforce.ws.ConnectorConfig;

public class WscSession {
    static Object connect(String sessionId, String serverUrl) throws Exception {
        ConnectorConfig config = new ConnectorConfig();
        config.setSessionId(sessionId);
        config.setServiceEndpoint(serverUrl);
        return Connector.newConnection(config);
    }
}
