package signals

// maxFixedDepth bounds variable-tracing recursion when checking whether a value
// is fixed in source.
const maxFixedDepth = 4

// maxFixedSites caps the number of assignment sites inspected for a variable.
const maxFixedSites = 32

// maxURLLength bounds the length of a string considered as a URL in parseURL.
const maxURLLength = 2048
