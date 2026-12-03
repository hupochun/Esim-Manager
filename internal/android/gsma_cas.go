package android

import "strings"

// GSMACIRootPKID describes a known GSMA SGP.22 Root Certificate Issuer (CI) entry.
type GSMACIRootPKID struct {
	PKIDHex  string `json:"pkidHex"`
	Name     string `json:"name"`
	Operator string `json:"operator"`
	Scope    string `json:"scope"`
}

// GSMACICert holds an optional embedded GSMA CI certificate payload.
type GSMACICert struct {
	PKIDHex string
	Name    string
	PEM     []byte
}

var knownGSMACIs = []GSMACIRootPKID{
	{
		PKIDHex:  "81370f5125d0b1d408d4c3b232e6d25e795bebfb",
		Name:     "GSM Association - RSP2 Root CI1",
		Operator: "DigiCert",
		Scope:    "SGP.22 Live Production",
	},
	{
		PKIDHex:  "4c27967ad20c14b391e9601e41e604ad57c0222f",
		Name:     "OISITE GSMA CI G1",
		Operator: "WISeKey / SEALSQ",
		Scope:    "SGP.22 Live Production",
	},
}

// KnownGSMACIRootPKIDs returns the verified GSMA SGP.22 Root CI PKID metadata registry.
func KnownGSMACIRootPKIDs() []GSMACIRootPKID {
	out := make([]GSMACIRootPKID, len(knownGSMACIs))
	copy(out, knownGSMACIs)
	return out
}

// LookupGSMACIRootPKID matches a hex SubjectKeyIdentifier/PKID against KnownGSMACIRootPKIDs.
func LookupGSMACIRootPKID(pkidHex string) (GSMACIRootPKID, bool) {
	norm := strings.ToLower(strings.TrimSpace(pkidHex))
	norm = strings.ReplaceAll(norm, ":", "")
	for _, ci := range knownGSMACIs {
		if ci.PKIDHex == norm {
			return ci, true
		}
	}
	return GSMACIRootPKID{}, false
}

// EmbeddedGSMACICerts returns bundled GSMA Root CI PEM certificates if present.
// Authentic commercial GSMA Root CI certificates are not fabricated here; operators needing
// private GSMA-PKI roots place PEM/DER files into /data/adb/esim_manager/certs/ or pass
// them via TrustPoolOptions.ExtraPEMs.
func EmbeddedGSMACICerts() []GSMACICert {
	return nil
}
