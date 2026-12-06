package provisioner

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.step.sm/crypto/x509util"

	"github.com/smallstep/certificates/authority/policy/usage"
)

func TestCustomTemplateOptions_UsageTemplateType(t *testing.T) {
	t.Run("explicit type", func(t *testing.T) {
		options, err := CustomTemplateOptions(
			&Options{X509: &X509Options{TemplateType: "signing"}},
			nil,
			x509util.DefaultLeafTemplate,
		)
		require.NoError(t, err)

		provider, ok := options.(interface{ UsageTemplateType() usage.TemplateType })
		require.True(t, ok)
		assert.Equal(t, usage.TemplateSigning, provider.UsageTemplateType())
	})

	t.Run("default leaf inferred", func(t *testing.T) {
		options, err := TemplateOptions(nil, nil)
		require.NoError(t, err)

		provider, ok := options.(interface{ UsageTemplateType() usage.TemplateType })
		require.True(t, ok)
		assert.Equal(t, usage.TemplateTLSLeaf, provider.UsageTemplateType())
	})

	t.Run("builtin iid inferred", func(t *testing.T) {
		options, err := CustomTemplateOptions(nil, nil, x509util.DefaultIIDLeafTemplate)
		require.NoError(t, err)

		provider, ok := options.(interface{ UsageTemplateType() usage.TemplateType })
		require.True(t, ok)
		assert.Equal(t, usage.TemplateIIDLeaf, provider.UsageTemplateType())
	})

	t.Run("custom template without explicit type", func(t *testing.T) {
		options, err := CustomTemplateOptions(
			&Options{X509: &X509Options{Template: `{"keyUsage":["digitalSignature"]}`}},
			nil,
			x509util.DefaultLeafTemplate,
		)
		require.NoError(t, err)

		provider, ok := options.(interface{ UsageTemplateType() usage.TemplateType })
		require.True(t, ok)
		assert.Equal(t, usage.TemplateCustom, provider.UsageTemplateType())
	})

	t.Run("invalid explicit type", func(t *testing.T) {
		_, err := CustomTemplateOptions(
			&Options{X509: &X509Options{TemplateType: "not-a-profile"}},
			nil,
			x509util.DefaultLeafTemplate,
		)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "invalid x509.templateType")
	})
}
