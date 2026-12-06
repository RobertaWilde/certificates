package authority

import (
	"context"
	"crypto/x509"
	"errors"
	"net/http"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.step.sm/crypto/keyutil"
	"go.step.sm/crypto/x509util"

	"github.com/smallstep/certificates/api/render"
	"github.com/smallstep/certificates/authority/policy/usage"
	"github.com/smallstep/certificates/authority/provisioner"
)

func TestAuthority_SignUsagePolicyRejectsBroadSigningTemplate(t *testing.T) {
	authority := testAuthority(t)
	_, signer, err := keyutil.GenerateDefaultKeyPair()
	require.NoError(t, err)
	csr := getCSR(t, signer)

	templateData := x509util.CreateTemplateData("smallstep test", []string{"test.smallstep.com"})
	templateOptions, err := provisioner.CustomTemplateOptions(
		&provisioner.Options{
			X509: &provisioner.X509Options{
				TemplateType: string(usage.TemplateSigning),
				Template: `{
					"subject": {"commonName": "smallstep test"},
					"dnsNames": ["test.smallstep.com"],
					"keyUsage": ["digitalSignature", "keyEncipherment"],
					"extKeyUsage": ["codeSigning"]
				}`,
			},
		},
		templateData,
		x509util.DefaultLeafTemplate,
	)
	require.NoError(t, err)

	chain, err := authority.SignWithContext(context.Background(), csr, provisioner.SignOptions{}, templateOptions)
	require.Error(t, err)
	assert.Nil(t, chain)

	var statusError render.StatusCodedError
	require.True(t, errors.As(err, &statusError))
	assert.Equal(t, http.StatusForbidden, statusError.StatusCode())
	assert.Contains(t, err.Error(), "keyEncipherment")

	var usageError *usage.ViolationError
	require.True(t, errors.As(err, &usageError))
	codes := make(map[string]bool)
	for _, violation := range usageError.Violations {
		codes[violation.Code] = true
	}
	assert.True(t, codes["key-usage-not-allowed"])
}

func TestAuthority_SignUsagePolicyAllowsScopedSigningTemplate(t *testing.T) {
	authority := testAuthority(t)
	_, signer, err := keyutil.GenerateDefaultKeyPair()
	require.NoError(t, err)
	csr := getCSR(t, signer)

	templateData := x509util.CreateTemplateData("smallstep test", []string{"test.smallstep.com"})
	templateOptions, err := provisioner.CustomTemplateOptions(
		&provisioner.Options{
			X509: &provisioner.X509Options{
				TemplateType: string(usage.TemplateSigning),
				Template: `{
					"subject": {"commonName": "smallstep test"},
					"dnsNames": ["test.smallstep.com"],
					"keyUsage": ["digitalSignature"],
					"extKeyUsage": ["codeSigning"]
				}`,
			},
		},
		templateData,
		x509util.DefaultLeafTemplate,
	)
	require.NoError(t, err)

	chain, err := authority.SignWithContext(context.Background(), csr, provisioner.SignOptions{}, templateOptions)
	require.NoError(t, err)
	require.Len(t, chain, 2)

	leaf := chain[0]
	assert.Equal(t, x509.KeyUsageDigitalSignature, leaf.KeyUsage)
	assert.Equal(t, []x509.ExtKeyUsage{x509.ExtKeyUsageCodeSigning}, leaf.ExtKeyUsage)
}

func TestAuthority_SignUsagePolicyClassifiesDefaultLeaf(t *testing.T) {
	authority := testAuthority(t)
	_, signer, err := keyutil.GenerateDefaultKeyPair()
	require.NoError(t, err)
	csr := getCSR(t, signer)

	templateOptions, err := provisioner.TemplateOptions(nil, x509util.CreateTemplateData("smallstep test", []string{"test.smallstep.com"}))
	require.NoError(t, err)

	chain, err := authority.SignWithContext(context.Background(), csr, provisioner.SignOptions{}, templateOptions)
	require.NoError(t, err)
	require.Len(t, chain, 2)
	assert.Equal(t, x509.KeyUsageDigitalSignature, chain[0].KeyUsage)
	assert.Equal(t, []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth}, chain[0].ExtKeyUsage)
}
