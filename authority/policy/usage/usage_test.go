package usage_test

import (
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.step.sm/crypto/x509util"

	"github.com/smallstep/certificates/authority/policy/usage"
)

func signingCertificate() *x509.Certificate {
	return &x509.Certificate{
		KeyUsage:    x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageCodeSigning},
	}
}

func tlsCertificate() *x509.Certificate {
	return &x509.Certificate{
		KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage: []x509.ExtKeyUsage{
			x509.ExtKeyUsageServerAuth,
			x509.ExtKeyUsageClientAuth,
		},
	}
}

func mustEKUExtension(t *testing.T, usages ...x509.ExtKeyUsage) pkix.Extension {
	t.Helper()
	extension, err := x509util.ExtKeyUsage(usages).Extension(nil)
	require.NoError(t, err)
	return pkix.Extension{
		Id:       asn1.ObjectIdentifier(extension.ID),
		Critical: extension.Critical,
		Value:    extension.Value,
	}
}

func violationCodes(result usage.ValidationResult) map[string]bool {
	codes := make(map[string]bool, len(result.Violations))
	for _, violation := range result.Violations {
		codes[violation.Code] = true
	}
	return codes
}

func TestUsageEvaluationTable(t *testing.T) {
	guard := usage.DefaultGuard()

	tests := []struct {
		name         string
		template     usage.TemplateType
		request      *x509.Certificate
		wantDecision usage.Decision
		wantCodes    []string
	}{
		{
			name:         "signing exact allowed",
			template:     usage.TemplateSigning,
			request:      signingCertificate(),
			wantDecision: usage.DecisionAllowed,
		},
		{
			name:         "tls default RSA profile allowed",
			template:     usage.TemplateTLSLeaf,
			request:      tlsCertificate(),
			wantDecision: usage.DecisionAllowed,
		},
		{
			name:         "ca exact allowed",
			template:     usage.TemplateCA,
			request:      &x509.Certificate{KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign},
			wantDecision: usage.DecisionAllowed,
		},
		{
			name:         "boundary/empty-usage",
			template:     usage.TemplateSigning,
			request:      &x509.Certificate{},
			wantDecision: usage.DecisionDenied,
			wantCodes: []string{
				"empty-key-usage",
				"empty-extended-key-usage",
			},
		},
		{
			name:     "boundary/empty-key-usage-only",
			template: usage.TemplateSigning,
			request: &x509.Certificate{
				ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageCodeSigning},
			},
			wantDecision: usage.DecisionDenied,
			wantCodes:    []string{"empty-key-usage"},
		},
		{
			name:     "boundary/empty-extended-key-usage-only",
			template: usage.TemplateSigning,
			request: &x509.Certificate{
				KeyUsage: x509.KeyUsageDigitalSignature,
			},
			wantDecision: usage.DecisionDenied,
			wantCodes:    []string{"empty-extended-key-usage"},
		},
		{
			name:     "boundary/key-usage-superset-adds-encryption",
			template: usage.TemplateSigning,
			request: &x509.Certificate{
				KeyUsage:    x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
				ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageCodeSigning},
			},
			wantDecision: usage.DecisionDenied,
			wantCodes:    []string{"key-usage-not-allowed"},
		},
		{
			name:     "boundary/extended-key-usage-superset",
			template: usage.TemplateSigning,
			request: &x509.Certificate{
				KeyUsage: x509.KeyUsageDigitalSignature,
				ExtKeyUsage: []x509.ExtKeyUsage{
					x509.ExtKeyUsageCodeSigning,
					x509.ExtKeyUsageServerAuth,
				},
			},
			wantDecision: usage.DecisionDenied,
			wantCodes:    []string{"extended-key-usage-not-allowed"},
		},
		{
			name:     "boundary/duplicate-extension-block",
			template: usage.TemplateTLSLeaf,
			request: func() *x509.Certificate {
				cert := tlsCertificate()
				extension := mustEKUExtension(t, x509.ExtKeyUsageServerAuth)
				cert.ExtraExtensions = []pkix.Extension{extension, extension}
				return cert
			}(),
			wantDecision: usage.DecisionDenied,
			wantCodes:    []string{"duplicate-extension"},
		},
		{
			name:     "boundary/duplicate-extended-key-usage-value",
			template: usage.TemplateTLSLeaf,
			request: func() *x509.Certificate {
				cert := tlsCertificate()
				cert.ExtraExtensions = []pkix.Extension{
					mustEKUExtension(t, x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageServerAuth),
				}
				return cert
			}(),
			wantDecision: usage.DecisionDenied,
			wantCodes:    []string{"duplicate-extended-key-usage"},
		},
		{
			name:     "boundary/duplicate-structured-extended-key-usage",
			template: usage.TemplateTLSLeaf,
			request: &x509.Certificate{
				KeyUsage: x509.KeyUsageDigitalSignature,
				ExtKeyUsage: []x509.ExtKeyUsage{
					x509.ExtKeyUsageServerAuth,
					x509.ExtKeyUsageServerAuth,
				},
			},
			wantDecision: usage.DecisionDenied,
			wantCodes:    []string{"duplicate-extended-key-usage"},
		},
		{
			name:         "unknown-template-fails-closed",
			template:     usage.TemplateType("not-a-template"),
			request:      tlsCertificate(),
			wantDecision: usage.DecisionDenied,
			wantCodes:    []string{"unknown-template-type"},
		},
		{
			name:         "unknown-eku-oid-rejected",
			template:     usage.TemplateSigning,
			request:      &x509.Certificate{KeyUsage: x509.KeyUsageDigitalSignature, UnknownExtKeyUsage: []asn1.ObjectIdentifier{{1, 2, 3, 4, 5}}},
			wantDecision: usage.DecisionDenied,
			wantCodes:    []string{"unknown-extended-key-usage-not-allowed"},
		},
		{
			name:     "ca-with-eku-rejected",
			template: usage.TemplateCA,
			request: &x509.Certificate{
				KeyUsage:    x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
				ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
			},
			wantDecision: usage.DecisionDenied,
			wantCodes:    []string{"extended-key-usage-forbidden"},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			result := guard.Check(tc.template, tc.request)
			assert.Equal(t, tc.wantDecision, result.Decision)
			codes := violationCodes(result)
			for _, code := range tc.wantCodes {
				assert.Truef(t, codes[code], "expected violation code %q in %v", code, result.Violations)
			}
			if tc.wantDecision == usage.DecisionAllowed {
				require.NoError(t, result.Err())
			} else {
				require.Error(t, result.Err())
			}
		})
	}
}

func TestUsageTable_TemplateModifiedAfterSelection(t *testing.T) {
	guard := usage.DefaultGuard()
	request := usage.IssuanceRequest{
		Template:    usage.TemplateSigning,
		Certificate: signingCertificate(),
	}

	result := guard.Evaluate(request)
	require.True(t, result.Allowed(), result.Err())

	request.Certificate.KeyUsage |= x509.KeyUsageKeyEncipherment
	request.Certificate.ExtKeyUsage = append(request.Certificate.ExtKeyUsage, x509.ExtKeyUsageServerAuth)

	result = guard.Evaluate(request)
	require.False(t, result.Allowed())
	codes := violationCodes(result)
	assert.True(t, codes["key-usage-not-allowed"])
	assert.True(t, codes["extended-key-usage-not-allowed"])
	assert.Contains(t, result.Err().Error(), "keyEncipherment")
}

func TestParseTemplateType(t *testing.T) {
	tests := []struct {
		input string
		want  usage.TemplateType
		ok    bool
	}{
		{input: "signing", want: usage.TemplateSigning, ok: true},
		{input: " CODE-SIGNING ", want: usage.TemplateCodeSigning, ok: true},
		{input: "tls", want: usage.TemplateTLSLeaf, ok: true},
		{input: "ca", want: usage.TemplateCA, ok: true},
		{input: "emailProtection", want: usage.TemplateEmailProtection, ok: true},
		{input: "bogus", want: usage.TemplateUnknown, ok: false},
	}
	for _, tc := range tests {
		t.Run(tc.input, func(t *testing.T) {
			got, ok := usage.ParseTemplateType(tc.input)
			assert.Equal(t, tc.ok, ok)
			assert.Equal(t, tc.want, got)
		})
	}
}

func TestClassifyCertificate(t *testing.T) {
	tests := []struct {
		name string
		cert *x509.Certificate
		want usage.TemplateType
	}{
		{name: "ca", cert: &x509.Certificate{BasicConstraintsValid: true, IsCA: true, KeyUsage: x509.KeyUsageCertSign}, want: usage.TemplateCA},
		{name: "tls", cert: tlsCertificate(), want: usage.TemplateTLSLeaf},
		{name: "client", cert: &x509.Certificate{KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}, want: usage.TemplateClientAuth},
		{name: "signing", cert: signingCertificate(), want: usage.TemplateCodeSigning},
		{name: "unknown", cert: &x509.Certificate{KeyUsage: x509.KeyUsageDigitalSignature}, want: usage.TemplateCustom},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.want, usage.ClassifyCertificate(tc.cert))
		})
	}
}

func TestGuard_10000ChecksWithin300Milliseconds(t *testing.T) {
	guard := usage.DefaultGuard()
	certificate := tlsCertificate()
	const iterations = 10000

	start := time.Now()
	for i := 0; i < iterations; i++ {
		result := guard.Check(usage.TemplateTLSLeaf, certificate)
		if !result.Allowed() {
			t.Fatalf("iteration %d rejected valid request: %v", i, result.Err())
		}
	}
	elapsed := time.Since(start)
	t.Logf("10,000 usage checks took %s (limit 300ms)", elapsed)
	assert.Less(t, elapsed, 300*time.Millisecond)
}

func BenchmarkGuard_Check(b *testing.B) {
	guard := usage.DefaultGuard()
	certificate := tlsCertificate()
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = guard.Check(usage.TemplateTLSLeaf, certificate)
	}
}

func TestDefaultTableDocumentsRequiredProfiles(t *testing.T) {
	table := usage.DefaultTable()
	required := map[usage.TemplateType]bool{
		usage.TemplateTLSLeaf:    false,
		usage.TemplateSigning:    false,
		usage.TemplateEncryption: false,
		usage.TemplateCA:         false,
		usage.TemplateCustom:     false,
	}
	for _, row := range table.Rows {
		if _, ok := required[row.Template]; ok {
			required[row.Template] = true
		}
		if row.Allowed.KeyUsage == 0 && !row.Allowed.ForbidExtendedKeyUsage {
			t.Errorf("row %s has no allowed key usage", row.Template)
		}
		for _, eku := range row.Allowed.ExtendedKeyUsage {
			if eku == x509.ExtKeyUsageAny {
				t.Errorf("row %s allows anyExtendedKeyUsage", row.Template)
			}
		}
	}
	for templateType, found := range required {
		assert.Truef(t, found, "missing required table row %s", templateType)
	}

	var builder strings.Builder
	for _, row := range table.Rows {
		_, ok := table.Row(row.Template)
		require.True(t, ok)
		builder.WriteString(string(row.Template))
	}
	assert.NotEmpty(t, builder.String())
}
