package jvmlike

// kotlinLambdaWindow is how many tokens a trailing lambda may span and still be
// read as a call. It also bounds the work done for each opening brace.
const kotlinLambdaWindow = 48
