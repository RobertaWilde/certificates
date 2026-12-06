package authority

import (
	"crypto/x509"

	"github.com/smallstep/certificates/authority/policy/usage"
)

// checkUsagePolicy evaluates the final unsigned certificate against the
// template's allowed key usage and extended key usage before signing.
func (a *Authority) checkUsagePolicy(templateType usage.TemplateType, certificate *x509.Certificate) error {
	if templateType == "" {
		templateType = usage.ClassifyCertificate(certificate)
	}
	return usage.DefaultGuard().Validate(templateType, certificate)
}
