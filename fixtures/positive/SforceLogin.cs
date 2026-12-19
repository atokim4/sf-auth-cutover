using SforceServiceReference;

public class Sf
{
    public LoginResult Login(string user, string pass)
    {
        var binding = new SforceService();
        return binding.login(user, pass); // @expect soap-login
    }
}
