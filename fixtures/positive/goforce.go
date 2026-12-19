package sf

import "github.com/nimajalali/go-force/force"

func Connect(id, secret, user, pass, token string) (*force.ForceApi, error) {
	return force.Create("v62.0", id, secret, user, pass, token, "production") // @expect oauth-password
}
