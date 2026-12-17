package keystore

const (
	// jksDigestBytes is the length of the trailing SHA-1 integrity digest in
	// Sun JKS and JCEKS keystores.
	jksDigestBytes = 20

	// maxSafeBagDepth caps recursive safeContentsBag nesting inside PKCS#12.
	maxSafeBagDepth = 8
)
