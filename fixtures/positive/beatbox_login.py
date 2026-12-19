import beatbox

svc = beatbox.PythonClient()
svc.login("user@example.com", "pw+token")  # @expect soap-login
