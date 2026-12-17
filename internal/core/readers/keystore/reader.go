// Package keystore reads binary keystore files (PKCS#12, JKS, JCEKS, BKS)
// without passwords or decryption and reports only the format and unencrypted
// outer algorithm identifiers stated in the file.
package keystore

import (
	"context"
	"encoding/asn1"
	"encoding/binary"
	"fmt"

	"encrypinv/internal/core/observe"
)

const (
	jksMagic   uint32 = 0xfeedfeed
	jceksMagic uint32 = 0xcececece
)

var (
	oidPKCS7Data          = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 7, 1}
	oidPKCS7SignedData    = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 7, 2}
	oidPKCS7EncryptedData = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 7, 6}
	oidPKCS8ShroudedKey   = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 12, 10, 1, 2}
	oidSafeContentsBag    = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 12, 10, 1, 6}
	oidPBES2              = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 5, 13}
	oidPBKDF2             = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 5, 12}
)

// Reader implements observe.Reader for keystore files.
type Reader struct{}

// New returns a keystore reader.
func New() observe.Reader { return Reader{} }

func fact(name, value string, kind observe.LitType) observe.Arg {
	return observe.Arg{Kind: observe.ArgLiteral, LitType: kind, Name: name, Value: observe.Sanitize(value)}
}

// Read inspects keystore bytes without trying passwords or decrypting, and
// emits KindPEM observations carrying format, algorithm OID, and parameter facts.
func (Reader) Read(ctx context.Context, f observe.File) ([]observe.Observation, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	data := f.Content
	if len(data) == 0 {
		return []observe.Observation{errorObs(f, fallbackFormat(f.Lang), "empty keystore file")}, nil
	}

	if len(data) >= 4 {
		magic := binary.BigEndian.Uint32(data[:4])
		if magic == jksMagic {
			return []observe.Observation{readJKS(f, "jks", data)}, nil
		}
		if magic == jceksMagic {
			return []observe.Observation{readJKS(f, "jceks", data)}, nil
		}
	}

	if data[0] == 0x30 {
		obs, err := readPKCS12(ctx, f, data)
		if err != nil {
			return []observe.Observation{errorObs(f, "pkcs12", err.Error())}, nil
		}
		observe.Sort(obs)
		return obs, nil
	}

	if f.Lang == "bks" {
		return []observe.Observation{readBKS(f, data)}, nil
	}

	return []observe.Observation{errorObs(f, fallbackFormat(f.Lang), "unrecognized or corrupt keystore format")}, nil
}

func fallbackFormat(lang string) string {
	switch lang {
	case "pkcs12", "jks", "jceks", "bks":
		return lang
	default:
		return "unknown"
	}
}

func errorObs(f observe.File, format, msg string) observe.Observation {
	o := f.New(observe.KindPEM, 1, 1)
	o.Symbol = "KEYSTORE"
	o.Value = "error"
	o.Args = []observe.Arg{
		fact("keystore", format, observe.LitString),
		fact("error", msg, observe.LitString),
	}
	o.Raw = observe.ClipRaw(format + ": " + msg)
	return o
}

func readJKS(f observe.File, format string, data []byte) observe.Observation {
	if len(data) < 12 {
		return errorObs(f, format, "truncated "+format+" keystore header")
	}
	version := binary.BigEndian.Uint32(data[4:8])
	count := binary.BigEndian.Uint32(data[8:12])
	if version != 1 && version != 2 {
		return errorObs(f, format, fmt.Sprintf("unsupported %s version %d", format, version))
	}
	if len(data) < 12+jksDigestBytes {
		return errorObs(f, format, "truncated "+format+" keystore (missing integrity digest)")
	}
	if err := walkJKSEntries(format, version, count, data[12:len(data)-jksDigestBytes]); err != nil {
		return errorObs(f, format, err.Error())
	}
	o := f.New(observe.KindPEM, 1, 1)
	o.Symbol = "KEYSTORE"
	o.Value = "store"
	o.Args = []observe.Arg{
		fact("keystore", format, observe.LitString),
		fact("version", fmt.Sprint(version), observe.LitNumber),
		fact("entries", fmt.Sprint(count), observe.LitNumber),
	}
	o.Raw = fmt.Sprintf("%s v%d", format, version)
	return o
}

func walkJKSEntries(format string, version, count uint32, body []byte) error {
	pos := 0
	if uint64(count) > uint64(len(body))/4 {
		return fmt.Errorf("corrupt %s keystore entry count %d", format, count)
	}
	readBytes := func(n int) error {
		if n < 0 || n > len(body)-pos {
			return fmt.Errorf("truncated %s keystore entry", format)
		}
		pos += n
		return nil
	}
	readU16Blob := func() error {
		if len(body)-pos < 2 {
			return fmt.Errorf("truncated %s keystore string", format)
		}
		n := int(binary.BigEndian.Uint16(body[pos : pos+2]))
		pos += 2
		return readBytes(n)
	}
	readU32Blob := func() error {
		if len(body)-pos < 4 {
			return fmt.Errorf("truncated %s keystore blob", format)
		}
		n := binary.BigEndian.Uint32(body[pos : pos+4])
		pos += 4
		if uint64(n) > uint64(len(body)-pos) {
			return fmt.Errorf("truncated %s keystore blob", format)
		}
		pos += int(n)
		return nil
	}
	for i := uint32(0); i < count; i++ {
		if len(body)-pos < 4 {
			return fmt.Errorf("truncated %s keystore entry table", format)
		}
		tag := binary.BigEndian.Uint32(body[pos : pos+4])
		pos += 4
		if err := readU16Blob(); err != nil { // alias
			return err
		}
		if err := readBytes(8); err != nil { // timestamp
			return err
		}
		switch tag {
		case 1: // private key entry
			if err := readU32Blob(); err != nil {
				return err
			}
			if len(body)-pos < 4 {
				return fmt.Errorf("truncated %s certificate chain count", format)
			}
			chainLen := binary.BigEndian.Uint32(body[pos : pos+4])
			pos += 4
			if uint64(chainLen) > uint64(len(body)-pos)/4 {
				return fmt.Errorf("corrupt %s certificate chain count %d", format, chainLen)
			}
			for j := uint32(0); j < chainLen; j++ {
				if version == 2 {
					if err := readU16Blob(); err != nil {
						return err
					}
				}
				if err := readU32Blob(); err != nil {
					return err
				}
			}
		case 2: // trusted cert entry
			if version == 2 {
				if err := readU16Blob(); err != nil {
					return err
				}
			}
			if err := readU32Blob(); err != nil {
				return err
			}
		case 3: // JCEKS secret key entry
			if format != "jceks" {
				return fmt.Errorf("unexpected entry tag %d in %s keystore", tag, format)
			}
			if err := readU32Blob(); err != nil {
				return err
			}
		default:
			return fmt.Errorf("unknown %s keystore entry tag %d", format, tag)
		}
	}
	return nil
}

func readBKS(f observe.File, data []byte) observe.Observation {
	if len(data) < 4 {
		return errorObs(f, "bks", "truncated BKS keystore header")
	}
	version := binary.BigEndian.Uint32(data[:4])
	if version != 1 && version != 2 {
		return errorObs(f, "bks", fmt.Sprintf("unsupported BKS version %d", version))
	}
	o := f.New(observe.KindPEM, 1, 1)
	o.Symbol = "KEYSTORE"
	o.Value = "store"
	o.Args = []observe.Arg{
		fact("keystore", "bks", observe.LitString),
		fact("version", fmt.Sprint(version), observe.LitNumber),
	}
	o.Raw = fmt.Sprintf("bks v%d", version)
	return o
}

// explicitInner returns the element wrapped by a [0] EXPLICIT tag. encoding/asn1
// hands a RawValue field back as the tagged element itself, so the element
// inside it is parsed here.
func explicitInner(rv asn1.RawValue) (asn1.RawValue, error) {
	var inner asn1.RawValue
	rest, err := asn1.Unmarshal(rv.Bytes, &inner)
	if err != nil {
		return inner, err
	}
	if len(rest) != 0 {
		return inner, fmt.Errorf("trailing bytes inside an explicit tag")
	}
	return inner, nil
}

type pfx struct {
	Version  int
	AuthSafe contentInfo
	MacData  macData `asn1:"optional"`
}

type contentInfo struct {
	ContentType asn1.ObjectIdentifier
	Content     asn1.RawValue `asn1:"tag:0,explicit,optional"`
}

type macData struct {
	Mac        digestInfo
	MacSalt    []byte
	Iterations int `asn1:"optional,default:1"`
}

type digestInfo struct {
	DigestAlgorithm algorithmIdentifier
	Digest          []byte
}

type algorithmIdentifier struct {
	Algorithm  asn1.ObjectIdentifier
	Parameters asn1.RawValue `asn1:"optional"`
}

type encryptedData struct {
	Version              int
	EncryptedContentInfo encryptedContentInfo
}

type encryptedContentInfo struct {
	ContentType                asn1.ObjectIdentifier
	ContentEncryptionAlgorithm algorithmIdentifier
	EncryptedContent           asn1.RawValue `asn1:"tag:0,optional"`
}

type safeBag struct {
	BagID         asn1.ObjectIdentifier
	BagValue      asn1.RawValue `asn1:"tag:0,explicit"`
	BagAttributes asn1.RawValue `asn1:"set,optional"`
}

type encryptedPrivateKeyInfo struct {
	EncryptionAlgorithm algorithmIdentifier
	EncryptedData       []byte
}

type pbeParameter struct {
	Salt       []byte
	Iterations int
}

type pbes2Params struct {
	KeyDerivationFunc algorithmIdentifier
	EncryptionScheme  algorithmIdentifier
}

func readPKCS12(ctx context.Context, f observe.File, data []byte) ([]observe.Observation, error) {
	var p pfx
	rest, err := asn1.Unmarshal(data, &p)
	if err != nil {
		return nil, fmt.Errorf("invalid or truncated PKCS#12 DER: %w", err)
	}
	if len(rest) != 0 {
		return nil, fmt.Errorf("trailing bytes after PKCS#12 PFX structure")
	}
	if p.Version != 3 {
		return nil, fmt.Errorf("unsupported PKCS#12 PFX version %d", p.Version)
	}
	if !p.AuthSafe.ContentType.Equal(oidPKCS7Data) && !p.AuthSafe.ContentType.Equal(oidPKCS7SignedData) {
		return nil, fmt.Errorf("unexpected PKCS#12 authSafe content type %s", p.AuthSafe.ContentType)
	}

	var out []observe.Observation
	if p.AuthSafe.ContentType.Equal(oidPKCS7Data) && len(p.AuthSafe.Content.Bytes) > 0 {
		oct, err := explicitInner(p.AuthSafe.Content)
		if err != nil || oct.Class != asn1.ClassUniversal || oct.Tag != asn1.TagOctetString {
			return nil, fmt.Errorf("malformed PKCS#12 authSafe octet string")
		}
		var safe []contentInfo
		rest, err := asn1.Unmarshal(oct.Bytes, &safe)
		if err != nil {
			return nil, fmt.Errorf("invalid PKCS#12 authenticatedSafe: %w", err)
		}
		if len(rest) != 0 {
			return nil, fmt.Errorf("trailing bytes in PKCS#12 authenticatedSafe")
		}
		for _, ci := range safe {
			if err := ctx.Err(); err != nil {
				return nil, err
			}
			switch {
			case ci.ContentType.Equal(oidPKCS7EncryptedData):
				if len(ci.Content.Bytes) == 0 {
					return nil, fmt.Errorf("empty encryptedData content")
				}
				var ed encryptedData
				if _, err := asn1.Unmarshal(ci.Content.Bytes, &ed); err != nil {
					return nil, fmt.Errorf("invalid PKCS#12 encryptedData: %w", err)
				}
				out = append(out, pbeObs(f, "encryptedData", ed.EncryptedContentInfo.ContentEncryptionAlgorithm))
			case ci.ContentType.Equal(oidPKCS7Data):
				if len(ci.Content.Bytes) == 0 {
					continue
				}
				oct, err := explicitInner(ci.Content)
				if err != nil || oct.Class != asn1.ClassUniversal || oct.Tag != asn1.TagOctetString {
					return nil, fmt.Errorf("malformed PKCS#12 SafeContents octet string")
				}
				if err := collectSafeBags(ctx, f, oct.Bytes, 0, &out); err != nil {
					return nil, err
				}
			}
		}
	}

	if len(p.MacData.Mac.DigestAlgorithm.Algorithm) > 0 {
		out = append(out, macObs(f, p.MacData))
	}

	if len(out) == 0 {
		o := f.New(observe.KindPEM, 1, 1)
		o.Symbol = "KEYSTORE"
		o.Value = "store"
		o.Args = []observe.Arg{
			fact("keystore", "pkcs12", observe.LitString),
			fact("version", "3", observe.LitNumber),
		}
		o.Raw = "pkcs12 v3"
		out = append(out, o)
	}
	return out, nil
}

func collectSafeBags(ctx context.Context, f observe.File, der []byte, depth int, out *[]observe.Observation) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if depth > maxSafeBagDepth {
		return nil
	}
	var bags []safeBag
	rest, err := asn1.Unmarshal(der, &bags)
	if err != nil {
		return fmt.Errorf("invalid PKCS#12 SafeContents: %w", err)
	}
	if len(rest) != 0 {
		return fmt.Errorf("trailing bytes in PKCS#12 SafeContents")
	}
	for _, bag := range bags {
		switch {
		case bag.BagID.Equal(oidPKCS8ShroudedKey):
			var epki encryptedPrivateKeyInfo
			if _, err := asn1.Unmarshal(bag.BagValue.Bytes, &epki); err != nil {
				return fmt.Errorf("invalid PKCS#8 shroudedKeyBag: %w", err)
			}
			*out = append(*out, pbeObs(f, "shroudedKeyBag", epki.EncryptionAlgorithm))
		case bag.BagID.Equal(oidSafeContentsBag):
			if len(bag.BagValue.Bytes) > 0 {
				if err := collectSafeBags(ctx, f, bag.BagValue.Bytes, depth+1, out); err != nil {
					return err
				}
			}
		}
	}
	return nil
}

func pbeObs(f observe.File, container string, alg algorithmIdentifier) observe.Observation {
	o := f.New(observe.KindPEM, 1, 1)
	o.Symbol = "KEYSTORE"
	if alg.Algorithm.Equal(oidPBES2) {
		o.Value = "pbes2"
		args := []observe.Arg{
			fact("keystore", "pkcs12", observe.LitString),
			fact("container", container, observe.LitString),
		}
		var params pbes2Params
		if _, err := asn1.Unmarshal(alg.Parameters.FullBytes, &params); err == nil {
			kdfOID := params.KeyDerivationFunc.Algorithm.String()
			cipherOID := params.EncryptionScheme.Algorithm.String()
			if kdfOID != "" {
				args = append(args, fact("kdf_oid", kdfOID, observe.LitString))
			}
			if params.KeyDerivationFunc.Algorithm.Equal(oidPBKDF2) {
				iters, prfOID, prfOmitted := parsePBKDF2Params(params.KeyDerivationFunc.Parameters.FullBytes)
				if iters > 0 {
					args = append(args, fact("kdf_iterations", fmt.Sprint(iters), observe.LitNumber))
				}
				if prfOID != "" {
					args = append(args, fact("prf_oid", prfOID, observe.LitString))
				} else if prfOmitted {
					args = append(args, fact("prf_default", "true", observe.LitBool))
				}
			}
			if cipherOID != "" {
				args = append(args, fact("cipher_oid", cipherOID, observe.LitString))
			}
			o.Raw = observe.ClipRaw("pbes2:" + kdfOID + "+" + cipherOID)
		} else {
			args = append(args, fact("oid", alg.Algorithm.String(), observe.LitString))
			o.Raw = "pbes2:unparsed"
		}
		o.Args = args
		return o
	}

	oid := alg.Algorithm.String()
	o.Value = "legacy-pbe"
	args := []observe.Arg{
		fact("keystore", "pkcs12", observe.LitString),
		fact("container", container, observe.LitString),
		fact("oid", oid, observe.LitString),
	}
	if len(alg.Parameters.FullBytes) > 0 {
		var pbe pbeParameter
		if _, err := asn1.Unmarshal(alg.Parameters.FullBytes, &pbe); err == nil && pbe.Iterations > 0 {
			args = append(args, fact("iterations", fmt.Sprint(pbe.Iterations), observe.LitNumber))
		}
	}
	o.Args = args
	o.Raw = observe.ClipRaw("pbe:" + oid)
	return o
}

func parsePBKDF2Params(der []byte) (iterations int, prfOID string, prfOmitted bool) {
	if len(der) == 0 {
		return 0, "", false
	}
	var seq asn1.RawValue
	if _, err := asn1.Unmarshal(der, &seq); err != nil || seq.Class != asn1.ClassUniversal || seq.Tag != asn1.TagSequence {
		return 0, "", false
	}
	rest := seq.Bytes
	var child asn1.RawValue
	// 0: salt (OCTET STRING or AlgorithmIdentifier)
	var err error
	if rest, err = asn1.Unmarshal(rest, &child); err != nil {
		return 0, "", false
	}
	// 1: iterationCount INTEGER
	if rest, err = asn1.Unmarshal(rest, &iterations); err != nil {
		iterations = 0
	}
	// optional keyLength INTEGER and/or prf AlgorithmIdentifier SEQUENCE
	for len(rest) > 0 {
		var next asn1.RawValue
		nextRest, err := asn1.Unmarshal(rest, &next)
		if err != nil {
			break
		}
		rest = nextRest
		if next.Class == asn1.ClassUniversal && next.Tag == asn1.TagSequence {
			var prf algorithmIdentifier
			if _, err := asn1.Unmarshal(next.FullBytes, &prf); err == nil {
				prfOID = prf.Algorithm.String()
			}
		}
	}
	if prfOID == "" {
		prfOmitted = true
	}
	return iterations, prfOID, prfOmitted
}

func macObs(f observe.File, m macData) observe.Observation {
	oid := m.Mac.DigestAlgorithm.Algorithm.String()
	o := f.New(observe.KindPEM, 1, 1)
	o.Symbol = "KEYSTORE"
	o.Value = "mac"
	args := []observe.Arg{
		fact("keystore", "pkcs12", observe.LitString),
		fact("mac_oid", oid, observe.LitString),
	}
	if m.Iterations > 0 {
		args = append(args, fact("iterations", fmt.Sprint(m.Iterations), observe.LitNumber))
	}
	o.Args = args
	o.Raw = observe.ClipRaw("mac:" + oid)
	return o
}
