// Package usage enforces the allowed key usage and extended key usage
// extensions for an X.509 issuance template.
package usage

import (
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"fmt"
	"sort"
	"strings"
)

var (
	// OIDKeyUsage is the X.509 keyUsage extension OID.
	OIDKeyUsage = asn1.ObjectIdentifier{2, 5, 29, 15}
	// OIDExtendedKeyUsage is the X.509 extendedKeyUsage extension OID.
	OIDExtendedKeyUsage = asn1.ObjectIdentifier{2, 5, 29, 37}
)

// TemplateType identifies the logical certificate template profile.
type TemplateType string

const (
	// TemplateUnknown is used when a template type cannot be determined.
	TemplateUnknown TemplateType = "unknown"
	// TemplateTLSLeaf is the generic TLS server/client leaf profile.
	TemplateTLSLeaf TemplateType = "tls-leaf"
	// TemplateIIDLeaf is an instance-identity leaf profile.
	TemplateIIDLeaf TemplateType = "iid-leaf"
	// TemplateAdminLeaf is an administrator/OIDC/Kubernetes leaf profile.
	TemplateAdminLeaf TemplateType = "admin-leaf"
	// TemplateClientAuth is a client-authentication-only leaf profile.
	TemplateClientAuth TemplateType = "client-auth"
	// TemplateSigning is a signature-only profile that must not carry encryption usage.
	TemplateSigning TemplateType = "signing"
	// TemplateEncryption is an encryption-oriented profile.
	TemplateEncryption TemplateType = "encryption"
	// TemplateCodeSigning is a code-signing profile.
	TemplateCodeSigning TemplateType = "code-signing"
	// TemplateEmailProtection is an S/MIME email protection profile.
	TemplateEmailProtection TemplateType = "email-protection"
	// TemplateOCSPSigning is an OCSP responder signing profile.
	TemplateOCSPSigning TemplateType = "ocsp-signing"
	// TemplateTimeStamping is an RFC 3161 time-stamping profile.
	TemplateTimeStamping TemplateType = "time-stamping"
	// TemplateCA is a certificate authority profile.
	TemplateCA TemplateType = "ca"
	// TemplateCustom is an explicitly supplied custom template without a narrower profile.
	TemplateCustom TemplateType = "custom"
)

// Decision is the result of evaluating an issuance request.
type Decision string

const (
	// DecisionAllowed means the request is within the template's allowed usage.
	DecisionAllowed Decision = "allowed"
	// DecisionDenied means the request violates one or more usage constraints.
	DecisionDenied Decision = "denied"
)

// Violation describes one rejected usage condition.
type Violation struct {
	Code     string       `json:"code"`
	Message  string       `json:"message"`
	Template TemplateType `json:"template"`
	Field    string       `json:"field,omitempty"`
	Expected string       `json:"expected,omitempty"`
	Actual   string       `json:"actual,omitempty"`
}

// Error implements error.
func (v Violation) Error() string {
	return v.Message
}

// ViolationError contains all usage violations found for an issuance request.
type ViolationError struct {
	Template   TemplateType
	Violations []Violation
}

// Error implements error.
func (e *ViolationError) Error() string {
	if e == nil || len(e.Violations) == 0 {
		return "certificate usage policy violation"
	}
	parts := make([]string, 0, len(e.Violations))
	for _, violation := range e.Violations {
		parts = append(parts, violation.Message)
	}
	return fmt.Sprintf("certificate usage policy rejected template %q: %s", e.Template, strings.Join(parts, "; "))
}

// AllowedUsage is the maximum usage set permitted by a template row.
type AllowedUsage struct {
	KeyUsage                     x509.KeyUsage
	ExtendedKeyUsage             []x509.ExtKeyUsage
	UnknownExtendedKeyUsage      []asn1.ObjectIdentifier
	RequireKeyUsage              bool
	RequireExtendedKeyUsage      bool
	ForbidExtendedKeyUsage       bool
	AllowUnknownExtendedKeyUsage bool
}

// Row is one entry in the template-to-allowed-usage table.
type Row struct {
	Template TemplateType
	Name     string
	Allowed  AllowedUsage
}

// IssuanceRequest is the certificate template evaluated before signing.
type IssuanceRequest struct {
	Template    TemplateType
	Certificate *x509.Certificate
}

// ObservedUsage contains the effective usage and extension integrity facts.
type ObservedUsage struct {
	KeyUsage                      x509.KeyUsage
	KeyUsagePresent               bool
	ExtendedKeyUsage              []x509.ExtKeyUsage
	UnknownExtendedKeyUsage       []asn1.ObjectIdentifier
	ExtendedKeyUsagePresent       bool
	DuplicateExtensionOIDs        []asn1.ObjectIdentifier
	DuplicateExtendedKeyUsages    []x509.ExtKeyUsage
	DuplicateExtendedKeyUsageOIDs []asn1.ObjectIdentifier
	InvalidExtensions             []string
}

// ValidationResult is the deterministic table evaluation result.
type ValidationResult struct {
	Request    IssuanceRequest
	Row        *Row
	Observed   ObservedUsage
	Decision   Decision
	Violations []Violation
}

// Allowed reports whether the issuance request may be signed.
func (r ValidationResult) Allowed() bool {
	return r.Decision == DecisionAllowed && len(r.Violations) == 0
}

// Err returns a ViolationError when the result is denied.
func (r ValidationResult) Err() error {
	if r.Allowed() {
		return nil
	}
	return &ViolationError{Template: r.Request.Template, Violations: r.Violations}
}

// Table is the declarative template, allowed usage, request and result matrix.
type Table struct {
	Rows []Row
}

// DefaultTable returns the built-in strong usage constraints.
func DefaultTable() Table {
	return Table{Rows: defaultRows()}
}

// Row returns the table row for templateType.
func (t Table) Row(templateType TemplateType) (Row, bool) {
	for _, row := range t.Rows {
		if row.Template == templateType {
			return row, true
		}
	}
	return Row{}, false
}

// Evaluate checks an issuance request against the table and returns the result.
func (t Table) Evaluate(request IssuanceRequest) ValidationResult {
	result := ValidationResult{Request: request, Decision: DecisionDenied}
	if request.Certificate == nil {
		result.Violations = append(result.Violations, Violation{
			Code:     "nil-certificate",
			Message:  "certificate template is nil",
			Template: request.Template,
			Field:    "certificate",
		})
		return result
	}
	if normalized, ok := ParseTemplateType(string(request.Template)); ok {
		request.Template = normalized
		result.Request.Template = normalized
	}

	observed := observeUsage(request.Certificate)
	result.Observed = observed

	row, ok := t.Row(request.Template)
	if !ok {
		result.Violations = append(result.Violations, Violation{
			Code:     "unknown-template-type",
			Message:  fmt.Sprintf("unknown certificate template type %q", request.Template),
			Template: request.Template,
			Field:    "templateType",
			Actual:   string(request.Template),
		})
		return result
	}
	result.Row = &row

	for _, oid := range observed.DuplicateExtensionOIDs {
		result.Violations = append(result.Violations, Violation{
			Code:     "duplicate-extension",
			Message:  fmt.Sprintf("duplicate X.509 extension OID %s", oid),
			Template: row.Template,
			Field:    "extensions",
			Actual:   oid.String(),
		})
	}
	for _, usage := range observed.DuplicateExtendedKeyUsages {
		result.Violations = append(result.Violations, Violation{
			Code:     "duplicate-extended-key-usage",
			Message:  fmt.Sprintf("duplicate extended key usage %s", usage),
			Template: row.Template,
			Field:    "extKeyUsage",
			Actual:   usage.String(),
		})
	}
	for _, oid := range observed.DuplicateExtendedKeyUsageOIDs {
		result.Violations = append(result.Violations, Violation{
			Code:     "duplicate-extended-key-usage",
			Message:  fmt.Sprintf("duplicate extended key usage OID %s", oid),
			Template: row.Template,
			Field:    "extKeyUsage",
			Actual:   oid.String(),
		})
	}
	for _, detail := range observed.InvalidExtensions {
		result.Violations = append(result.Violations, Violation{
			Code:     "invalid-usage-extension",
			Message:  detail,
			Template: row.Template,
			Field:    "extensions",
		})
	}

	if row.Allowed.RequireKeyUsage && !observed.KeyUsagePresent {
		result.Violations = append(result.Violations, Violation{
			Code:     "empty-key-usage",
			Message:  "keyUsage is empty; every typed template must declare explicit key usage",
			Template: row.Template,
			Field:    "keyUsage",
			Expected: formatKeyUsage(row.Allowed.KeyUsage),
			Actual:   "none",
		})
	}

	if row.Allowed.RequireExtendedKeyUsage && !observed.ExtendedKeyUsagePresent {
		result.Violations = append(result.Violations, Violation{
			Code:     "empty-extended-key-usage",
			Message:  "extKeyUsage is empty; every typed leaf template must declare explicit extended key usage",
			Template: row.Template,
			Field:    "extKeyUsage",
			Expected: formatExtendedKeyUsages(row.Allowed.ExtendedKeyUsage),
			Actual:   "none",
		})
	}

	if disallowedKeyUsage := observed.KeyUsage &^ row.Allowed.KeyUsage; disallowedKeyUsage != 0 {
		result.Violations = append(result.Violations, Violation{
			Code:     "key-usage-not-allowed",
			Message:  fmt.Sprintf("keyUsage contains disallowed bits %s; template %q allows %s", formatKeyUsage(disallowedKeyUsage), row.Template, formatKeyUsage(row.Allowed.KeyUsage)),
			Template: row.Template,
			Field:    "keyUsage",
			Expected: formatKeyUsage(row.Allowed.KeyUsage),
			Actual:   formatKeyUsage(observed.KeyUsage),
		})
	}

	if row.Allowed.ForbidExtendedKeyUsage && observed.ExtendedKeyUsagePresent {
		result.Violations = append(result.Violations, Violation{
			Code:     "extended-key-usage-forbidden",
			Message:  fmt.Sprintf("template %q must not contain extendedKeyUsage; got %s", row.Template, formatObservedExtendedKeyUsages(observed)),
			Template: row.Template,
			Field:    "extKeyUsage",
			Expected: "none",
			Actual:   formatObservedExtendedKeyUsages(observed),
		})
	} else if !row.Allowed.ForbidExtendedKeyUsage {
		allowedEKUs := make(map[x509.ExtKeyUsage]struct{}, len(row.Allowed.ExtendedKeyUsage))
		for _, usage := range row.Allowed.ExtendedKeyUsage {
			allowedEKUs[usage] = struct{}{}
		}
		reportedEKUs := make(map[x509.ExtKeyUsage]struct{})
		for _, usage := range observed.ExtendedKeyUsage {
			if _, allowed := allowedEKUs[usage]; allowed {
				continue
			}
			if _, reported := reportedEKUs[usage]; reported {
				continue
			}
			reportedEKUs[usage] = struct{}{}
			result.Violations = append(result.Violations, Violation{
				Code:     "extended-key-usage-not-allowed",
				Message:  fmt.Sprintf("extKeyUsage %s is not allowed by template %q; allowed %s", usage, row.Template, formatExtendedKeyUsages(row.Allowed.ExtendedKeyUsage)),
				Template: row.Template,
				Field:    "extKeyUsage",
				Expected: formatExtendedKeyUsages(row.Allowed.ExtendedKeyUsage),
				Actual:   usage.String(),
			})
		}

		allowedUnknownOIDs := make(map[string]struct{}, len(row.Allowed.UnknownExtendedKeyUsage))
		for _, oid := range row.Allowed.UnknownExtendedKeyUsage {
			allowedUnknownOIDs[oid.String()] = struct{}{}
		}
		reportedUnknownOIDs := make(map[string]struct{})
		for _, oid := range observed.UnknownExtendedKeyUsage {
			key := oid.String()
			if _, allowed := allowedUnknownOIDs[key]; allowed {
				continue
			}
			if row.Allowed.AllowUnknownExtendedKeyUsage {
				continue
			}
			if _, reported := reportedUnknownOIDs[key]; reported {
				continue
			}
			reportedUnknownOIDs[key] = struct{}{}
			result.Violations = append(result.Violations, Violation{
				Code:     "unknown-extended-key-usage-not-allowed",
				Message:  fmt.Sprintf("unknown extended key usage OID %s is not allowed by template %q", oid, row.Template),
				Template: row.Template,
				Field:    "extKeyUsage",
				Expected: formatOIDs(row.Allowed.UnknownExtendedKeyUsage),
				Actual:   key,
			})
		}
	}

	if len(result.Violations) == 0 {
		result.Decision = DecisionAllowed
	}
	return result
}

// Guard evaluates issuance requests against a table.
type Guard struct {
	table Table
}

// NewGuard creates a guard. An empty table falls back to DefaultTable.
func NewGuard(table Table) *Guard {
	if len(table.Rows) == 0 {
		table = DefaultTable()
	}
	return &Guard{table: table}
}

var defaultGuard = NewGuard(DefaultTable())

// DefaultGuard returns the process-wide strong usage guard.
func DefaultGuard() *Guard {
	return defaultGuard
}

// Table returns the guard's table.
func (g *Guard) Table() Table {
	return g.table
}

// Evaluate evaluates a request.
func (g *Guard) Evaluate(request IssuanceRequest) ValidationResult {
	return g.table.Evaluate(request)
}

// Check evaluates a certificate for a template type.
func (g *Guard) Check(templateType TemplateType, certificate *x509.Certificate) ValidationResult {
	return g.Evaluate(IssuanceRequest{Template: templateType, Certificate: certificate})
}

// Validate returns an error when the certificate is not allowed.
func (g *Guard) Validate(templateType TemplateType, certificate *x509.Certificate) error {
	return g.Check(templateType, certificate).Err()
}

// ParseTemplateType parses a configured template type.
func ParseTemplateType(value string) (TemplateType, bool) {
	normalized := TemplateType(strings.ToLower(strings.TrimSpace(value)))
	aliases := map[string]TemplateType{
		"leaf":              TemplateTLSLeaf,
		"tls":               TemplateTLSLeaf,
		"tls-leaf":          TemplateTLSLeaf,
		"tls-server-client": TemplateTLSLeaf,
		"iid":               TemplateIIDLeaf,
		"iid-leaf":          TemplateIIDLeaf,
		"admin":             TemplateAdminLeaf,
		"admin-leaf":        TemplateAdminLeaf,
		"client":            TemplateClientAuth,
		"client-auth":       TemplateClientAuth,
		"clientauth":        TemplateClientAuth,
		"signing":           TemplateSigning,
		"signature":         TemplateSigning,
		"sign":              TemplateSigning,
		"encryption":        TemplateEncryption,
		"encrypt":           TemplateEncryption,
		"code-signing":      TemplateCodeSigning,
		"codesigning":       TemplateCodeSigning,
		"codeSigning":       TemplateCodeSigning,
		"email":             TemplateEmailProtection,
		"email-protection":  TemplateEmailProtection,
		"emailprotection":   TemplateEmailProtection,
		"ocsp":              TemplateOCSPSigning,
		"ocsp-signing":      TemplateOCSPSigning,
		"timestamp":         TemplateTimeStamping,
		"time-stamping":     TemplateTimeStamping,
		"ca":                TemplateCA,
		"custom":            TemplateCustom,
	}
	if templateType, ok := aliases[string(normalized)]; ok {
		return templateType, true
	}
	for _, row := range DefaultTable().Rows {
		if row.Template == normalized {
			return row.Template, true
		}
	}
	return TemplateUnknown, false
}

// ClassifyCertificate infers a conservative template type from an unsigned
// certificate template when no explicit template type was propagated.
func ClassifyCertificate(certificate *x509.Certificate) TemplateType {
	if certificate == nil {
		return TemplateUnknown
	}
	observed := observeUsage(certificate)
	if certificate.BasicConstraintsValid && certificate.IsCA {
		return TemplateCA
	}

	switch {
	case containsExtKeyUsage(observed.ExtendedKeyUsage, x509.ExtKeyUsageOCSPSigning):
		return TemplateOCSPSigning
	case containsExtKeyUsage(observed.ExtendedKeyUsage, x509.ExtKeyUsageTimeStamping):
		return TemplateTimeStamping
	case containsExtKeyUsage(observed.ExtendedKeyUsage, x509.ExtKeyUsageCodeSigning):
		return TemplateCodeSigning
	case containsExtKeyUsage(observed.ExtendedKeyUsage, x509.ExtKeyUsageEmailProtection):
		return TemplateEmailProtection
	case containsExtKeyUsage(observed.ExtendedKeyUsage, x509.ExtKeyUsageServerAuth):
		return TemplateTLSLeaf
	case containsExtKeyUsage(observed.ExtendedKeyUsage, x509.ExtKeyUsageClientAuth):
		return TemplateClientAuth
	default:
		return TemplateCustom
	}
}

func defaultRows() []Row {
	leafTLSKU := x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment
	allLeafKU := x509.KeyUsageDigitalSignature |
		x509.KeyUsageContentCommitment |
		x509.KeyUsageKeyEncipherment |
		x509.KeyUsageDataEncipherment |
		x509.KeyUsageKeyAgreement |
		x509.KeyUsageEncipherOnly |
		x509.KeyUsageDecipherOnly
	allKnownLeafEKUs := []x509.ExtKeyUsage{
		x509.ExtKeyUsageServerAuth,
		x509.ExtKeyUsageClientAuth,
		x509.ExtKeyUsageCodeSigning,
		x509.ExtKeyUsageEmailProtection,
		x509.ExtKeyUsageIPSECEndSystem,
		x509.ExtKeyUsageIPSECTunnel,
		x509.ExtKeyUsageIPSECUser,
		x509.ExtKeyUsageTimeStamping,
		x509.ExtKeyUsageOCSPSigning,
		x509.ExtKeyUsageMicrosoftServerGatedCrypto,
		x509.ExtKeyUsageNetscapeServerGatedCrypto,
		x509.ExtKeyUsageMicrosoftCommercialCodeSigning,
		x509.ExtKeyUsageMicrosoftKernelCodeSigning,
	}

	return []Row{
		{
			Template: TemplateTLSLeaf,
			Name:     "Generic TLS server/client leaf",
			Allowed: AllowedUsage{
				KeyUsage:                leafTLSKU,
				ExtendedKeyUsage:        []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
				RequireKeyUsage:         true,
				RequireExtendedKeyUsage: true,
			},
		},
		{
			Template: TemplateIIDLeaf,
			Name:     "Cloud instance identity leaf",
			Allowed: AllowedUsage{
				KeyUsage:                leafTLSKU,
				ExtendedKeyUsage:        []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
				RequireKeyUsage:         true,
				RequireExtendedKeyUsage: true,
			},
		},
		{
			Template: TemplateAdminLeaf,
			Name:     "Administrator leaf",
			Allowed: AllowedUsage{
				KeyUsage:                leafTLSKU,
				ExtendedKeyUsage:        []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
				RequireKeyUsage:         true,
				RequireExtendedKeyUsage: true,
			},
		},
		{
			Template: TemplateClientAuth,
			Name:     "Client authentication leaf",
			Allowed: AllowedUsage{
				KeyUsage:                leafTLSKU,
				ExtendedKeyUsage:        []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
				RequireKeyUsage:         true,
				RequireExtendedKeyUsage: true,
			},
		},
		{
			Template: TemplateSigning,
			Name:     "Signature-only certificate",
			Allowed: AllowedUsage{
				KeyUsage:                x509.KeyUsageDigitalSignature | x509.KeyUsageContentCommitment,
				ExtendedKeyUsage:        []x509.ExtKeyUsage{x509.ExtKeyUsageCodeSigning},
				RequireKeyUsage:         true,
				RequireExtendedKeyUsage: true,
			},
		},
		{
			Template: TemplateCodeSigning,
			Name:     "Code signing certificate",
			Allowed: AllowedUsage{
				KeyUsage:                x509.KeyUsageDigitalSignature | x509.KeyUsageContentCommitment,
				ExtendedKeyUsage:        []x509.ExtKeyUsage{x509.ExtKeyUsageCodeSigning},
				RequireKeyUsage:         true,
				RequireExtendedKeyUsage: true,
			},
		},
		{
			Template: TemplateEncryption,
			Name:     "Encryption certificate",
			Allowed: AllowedUsage{
				KeyUsage:                x509.KeyUsageKeyEncipherment | x509.KeyUsageDataEncipherment | x509.KeyUsageKeyAgreement,
				ExtendedKeyUsage:        []x509.ExtKeyUsage{x509.ExtKeyUsageEmailProtection},
				RequireKeyUsage:         true,
				RequireExtendedKeyUsage: true,
			},
		},
		{
			Template: TemplateEmailProtection,
			Name:     "S/MIME email protection certificate",
			Allowed: AllowedUsage{
				KeyUsage:                allLeafKU,
				ExtendedKeyUsage:        []x509.ExtKeyUsage{x509.ExtKeyUsageEmailProtection},
				RequireKeyUsage:         true,
				RequireExtendedKeyUsage: true,
			},
		},
		{
			Template: TemplateOCSPSigning,
			Name:     "OCSP signing certificate",
			Allowed: AllowedUsage{
				KeyUsage:                x509.KeyUsageDigitalSignature,
				ExtendedKeyUsage:        []x509.ExtKeyUsage{x509.ExtKeyUsageOCSPSigning},
				RequireKeyUsage:         true,
				RequireExtendedKeyUsage: true,
			},
		},
		{
			Template: TemplateTimeStamping,
			Name:     "Time stamping certificate",
			Allowed: AllowedUsage{
				KeyUsage:                x509.KeyUsageDigitalSignature,
				ExtendedKeyUsage:        []x509.ExtKeyUsage{x509.ExtKeyUsageTimeStamping},
				RequireKeyUsage:         true,
				RequireExtendedKeyUsage: true,
			},
		},
		{
			Template: TemplateCA,
			Name:     "Certificate authority certificate",
			Allowed: AllowedUsage{
				KeyUsage:               x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
				RequireKeyUsage:        true,
				ForbidExtendedKeyUsage: true,
			},
		},
		{
			Template: TemplateCustom,
			Name:     "Custom leaf template",
			Allowed: AllowedUsage{
				KeyUsage:                allLeafKU,
				ExtendedKeyUsage:        allKnownLeafEKUs,
				RequireKeyUsage:         true,
				RequireExtendedKeyUsage: true,
			},
		},
	}
}

func observeUsage(certificate *x509.Certificate) ObservedUsage {
	observed := ObservedUsage{
		KeyUsage:                certificate.KeyUsage,
		KeyUsagePresent:         certificate.KeyUsage != 0,
		ExtendedKeyUsage:        append([]x509.ExtKeyUsage(nil), certificate.ExtKeyUsage...),
		UnknownExtendedKeyUsage: append([]asn1.ObjectIdentifier(nil), certificate.UnknownExtKeyUsage...),
		ExtendedKeyUsagePresent: len(certificate.ExtKeyUsage) > 0 || len(certificate.UnknownExtKeyUsage) > 0,
	}

	observed.DuplicateExtendedKeyUsages = duplicateExtKeyUsages(certificate.ExtKeyUsage)
	observed.DuplicateExtensionOIDs = append(
		duplicateObjectIdentifiers(extensionOIDs(certificate.Extensions)),
		duplicateObjectIdentifiers(extensionOIDs(certificate.ExtraExtensions))...,
	)
	observed.DuplicateExtensionOIDs = dedupObjectIdentifiers(observed.DuplicateExtensionOIDs)

	for _, extension := range certificate.ExtraExtensions {
		switch {
		case extension.Id.Equal(OIDKeyUsage):
			usage, err := parseKeyUsageExtension(extension.Value)
			if err != nil {
				observed.InvalidExtensions = append(observed.InvalidExtensions, fmt.Sprintf("invalid keyUsage extension %s: %v", extension.Id, err))
				continue
			}
			observed.KeyUsage |= usage
			observed.KeyUsagePresent = true
		case extension.Id.Equal(OIDExtendedKeyUsage):
			oids, err := parseExtendedKeyUsageExtension(extension.Value)
			if err != nil {
				observed.InvalidExtensions = append(observed.InvalidExtensions, fmt.Sprintf("invalid extKeyUsage extension %s: %v", extension.Id, err))
				continue
			}
			observed.ExtendedKeyUsagePresent = true
			observed.DuplicateExtendedKeyUsageOIDs = append(observed.DuplicateExtendedKeyUsageOIDs, duplicateObjectIdentifiers(oids)...)
			for _, oid := range oids {
				if usage, ok := extKeyUsageFromOID(oid); ok {
					observed.ExtendedKeyUsage = append(observed.ExtendedKeyUsage, usage)
				} else {
					observed.UnknownExtendedKeyUsage = append(observed.UnknownExtendedKeyUsage, oid)
				}
			}
		}
	}

	for _, extension := range certificate.Extensions {
		switch {
		case extension.Id.Equal(OIDKeyUsage):
			usage, err := parseKeyUsageExtension(extension.Value)
			if err != nil {
				observed.InvalidExtensions = append(observed.InvalidExtensions, fmt.Sprintf("invalid keyUsage extension %s: %v", extension.Id, err))
				continue
			}
			observed.KeyUsage |= usage
			observed.KeyUsagePresent = true
		case extension.Id.Equal(OIDExtendedKeyUsage):
			oids, err := parseExtendedKeyUsageExtension(extension.Value)
			if err != nil {
				observed.InvalidExtensions = append(observed.InvalidExtensions, fmt.Sprintf("invalid extKeyUsage extension %s: %v", extension.Id, err))
				continue
			}
			observed.ExtendedKeyUsagePresent = true
			observed.DuplicateExtendedKeyUsageOIDs = append(observed.DuplicateExtendedKeyUsageOIDs, duplicateObjectIdentifiers(oids)...)
			for _, oid := range oids {
				if usage, ok := extKeyUsageFromOID(oid); ok {
					observed.ExtendedKeyUsage = append(observed.ExtendedKeyUsage, usage)
				} else {
					observed.UnknownExtendedKeyUsage = append(observed.UnknownExtendedKeyUsage, oid)
				}
			}
		}
	}

	observed.DuplicateExtendedKeyUsageOIDs = dedupObjectIdentifiers(observed.DuplicateExtendedKeyUsageOIDs)
	return observed
}

func extensionOIDs(extensions []pkix.Extension) []asn1.ObjectIdentifier {
	oids := make([]asn1.ObjectIdentifier, 0, len(extensions))
	for _, extension := range extensions {
		oids = append(oids, extension.Id)
	}
	return oids
}

func duplicateObjectIdentifiers(oids []asn1.ObjectIdentifier) []asn1.ObjectIdentifier {
	counts := make(map[string]int, len(oids))
	var duplicates []asn1.ObjectIdentifier
	reported := make(map[string]struct{})
	for _, oid := range oids {
		key := oid.String()
		counts[key]++
		if counts[key] == 2 {
			if _, ok := reported[key]; !ok {
				duplicates = append(duplicates, oid)
				reported[key] = struct{}{}
			}
		}
	}
	sortObjectIdentifiers(duplicates)
	return duplicates
}

func dedupObjectIdentifiers(oids []asn1.ObjectIdentifier) []asn1.ObjectIdentifier {
	seen := make(map[string]struct{}, len(oids))
	result := make([]asn1.ObjectIdentifier, 0, len(oids))
	for _, oid := range oids {
		key := oid.String()
		if _, ok := seen[key]; ok {
			continue
		}
		seen[key] = struct{}{}
		result = append(result, oid)
	}
	sortObjectIdentifiers(result)
	return result
}

func sortObjectIdentifiers(oids []asn1.ObjectIdentifier) {
	sort.Slice(oids, func(i, j int) bool {
		return oids[i].String() < oids[j].String()
	})
}

func duplicateExtKeyUsages(usages []x509.ExtKeyUsage) []x509.ExtKeyUsage {
	counts := make(map[x509.ExtKeyUsage]int, len(usages))
	var duplicates []x509.ExtKeyUsage
	reported := make(map[x509.ExtKeyUsage]struct{})
	for _, usage := range usages {
		counts[usage]++
		if counts[usage] == 2 {
			if _, ok := reported[usage]; !ok {
				duplicates = append(duplicates, usage)
				reported[usage] = struct{}{}
			}
		}
	}
	sort.Slice(duplicates, func(i, j int) bool {
		return duplicates[i] < duplicates[j]
	})
	return duplicates
}

func parseKeyUsageExtension(value []byte) (x509.KeyUsage, error) {
	var bitString asn1.BitString
	if _, err := asn1.Unmarshal(value, &bitString); err != nil {
		return 0, err
	}
	var usage x509.KeyUsage
	for bit := 0; bit < 9; bit++ {
		if bitString.At(bit) != 0 {
			usage |= 1 << uint(bit)
		}
	}
	return usage, nil
}

func parseExtendedKeyUsageExtension(value []byte) ([]asn1.ObjectIdentifier, error) {
	var oids []asn1.ObjectIdentifier
	if _, err := asn1.Unmarshal(value, &oids); err != nil {
		return nil, err
	}
	return oids, nil
}

func extKeyUsageFromOID(oid asn1.ObjectIdentifier) (x509.ExtKeyUsage, bool) {
	for _, pair := range extKeyUsageOIDTable {
		if oid.Equal(pair.oid) {
			return pair.usage, true
		}
	}
	return 0, false
}

var extKeyUsageOIDTable = []struct {
	usage x509.ExtKeyUsage
	oid   asn1.ObjectIdentifier
}{
	{x509.ExtKeyUsageAny, asn1.ObjectIdentifier{2, 5, 29, 37, 0}},
	{x509.ExtKeyUsageServerAuth, asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 3, 1}},
	{x509.ExtKeyUsageClientAuth, asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 3, 2}},
	{x509.ExtKeyUsageCodeSigning, asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 3, 3}},
	{x509.ExtKeyUsageEmailProtection, asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 3, 4}},
	{x509.ExtKeyUsageIPSECEndSystem, asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 3, 5}},
	{x509.ExtKeyUsageIPSECTunnel, asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 3, 6}},
	{x509.ExtKeyUsageIPSECUser, asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 3, 7}},
	{x509.ExtKeyUsageTimeStamping, asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 3, 8}},
	{x509.ExtKeyUsageOCSPSigning, asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 3, 9}},
	{x509.ExtKeyUsageMicrosoftServerGatedCrypto, asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 311, 10, 3, 3}},
	{x509.ExtKeyUsageNetscapeServerGatedCrypto, asn1.ObjectIdentifier{2, 16, 840, 1, 113730, 4, 1}},
	{x509.ExtKeyUsageMicrosoftCommercialCodeSigning, asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 311, 2, 1, 22}},
	{x509.ExtKeyUsageMicrosoftKernelCodeSigning, asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 311, 61, 1, 1}},
}

func containsExtKeyUsage(usages []x509.ExtKeyUsage, wanted x509.ExtKeyUsage) bool {
	for _, usage := range usages {
		if usage == wanted {
			return true
		}
	}
	return false
}

func formatKeyUsage(mask x509.KeyUsage) string {
	if mask == 0 {
		return "none"
	}
	names := []struct {
		bit  x509.KeyUsage
		name string
	}{
		{x509.KeyUsageDigitalSignature, "digitalSignature"},
		{x509.KeyUsageContentCommitment, "contentCommitment"},
		{x509.KeyUsageKeyEncipherment, "keyEncipherment"},
		{x509.KeyUsageDataEncipherment, "dataEncipherment"},
		{x509.KeyUsageKeyAgreement, "keyAgreement"},
		{x509.KeyUsageCertSign, "certSign"},
		{x509.KeyUsageCRLSign, "crlSign"},
		{x509.KeyUsageEncipherOnly, "encipherOnly"},
		{x509.KeyUsageDecipherOnly, "decipherOnly"},
	}
	parts := make([]string, 0, len(names))
	for _, item := range names {
		if mask&item.bit != 0 {
			parts = append(parts, item.name)
		}
	}
	if len(parts) == 0 {
		return fmt.Sprintf("KeyUsage(%d)", int(mask))
	}
	return strings.Join(parts, "|")
}

func formatExtendedKeyUsages(usages []x509.ExtKeyUsage) string {
	if len(usages) == 0 {
		return "none"
	}
	parts := make([]string, 0, len(usages))
	for _, usage := range usages {
		parts = append(parts, usage.String())
	}
	return strings.Join(parts, ",")
}

func formatObservedExtendedKeyUsages(observed ObservedUsage) string {
	parts := make([]string, 0, len(observed.ExtendedKeyUsage)+len(observed.UnknownExtendedKeyUsage))
	for _, usage := range observed.ExtendedKeyUsage {
		parts = append(parts, usage.String())
	}
	for _, oid := range observed.UnknownExtendedKeyUsage {
		parts = append(parts, oid.String())
	}
	if len(parts) == 0 {
		return "none"
	}
	return strings.Join(parts, ",")
}

func formatOIDs(oids []asn1.ObjectIdentifier) string {
	if len(oids) == 0 {
		return "none"
	}
	parts := make([]string, 0, len(oids))
	for _, oid := range oids {
		parts = append(parts, oid.String())
	}
	return strings.Join(parts, ",")
}
