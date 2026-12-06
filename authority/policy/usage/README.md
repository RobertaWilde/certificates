# X.509 usage constraints

Package `usage` evaluates the final unsigned X.509 certificate against a
declarative template matrix before step-ca calls the signing CAS.

The production table is `usage.DefaultTable()`. Each row binds a template type
to the maximum permitted key usage and extended key usage sets. Requests are
subsets of those allowed sets; empty usage, unknown template types, duplicate
extension OIDs and duplicate EKU values are denied.

| Template | Allowed KU | Allowed EKU |
| --- | --- | --- |
| `tls-leaf`, `iid-leaf`, `admin-leaf` | `digitalSignature`, `keyEncipherment` | `serverAuth`, `clientAuth` |
| `client-auth` | `digitalSignature`, `keyEncipherment` | `clientAuth` |
| `signing`, `code-signing` | `digitalSignature`, `contentCommitment` | `codeSigning` |
| `encryption` | `keyEncipherment`, `dataEncipherment`, `keyAgreement` | `emailProtection` |
| `email-protection` | all non-CA KU bits | `emailProtection` |
| `ocsp-signing` | `digitalSignature` | `ocspSigning` |
| `time-stamping` | `digitalSignature` | `timeStamping` |
| `ca` | `certSign`, `crlSign` | none |
| `custom` | all non-CA KU bits | all standard non-`any` EKUs |

The evaluation structure is `Row` (template and allowed usage),
`IssuanceRequest` (template and certificate), and `ValidationResult`
(decision and violations). `Authority.signX509` invokes the guard after all
certificate modifiers/enforcers and before `CreateCertificate`.

Built-in leaf, IID, admin and attested templates are mapped automatically.
A provisioner can select a narrower profile for a custom template:

```json
{
  "options": {
    "x509": {
      "templateType": "signing",
      "template": "{\"keyUsage\":[\"digitalSignature\"],\"extKeyUsage\":[\"codeSigning\"]}"
    }
  }
}
```

Boundary and performance coverage:

```sh
go test ./authority/policy/usage -count=1
go test ./authority/policy/usage -run TestGuard_10000ChecksWithin300Milliseconds -v
go test ./authority/policy/usage -bench BenchmarkGuard_Check -benchtime=100000x
```

The 10,000-check acceptance test fails if validation takes at least 300 ms.
On the development machine it measured about 3 ms for 10,000 checks.
