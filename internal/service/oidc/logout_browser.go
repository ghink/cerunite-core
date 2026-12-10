package oidc

type logoutBrowserState struct {
	adminHash   string
	redirectURL string
	committed   bool
}
