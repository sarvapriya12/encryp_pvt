package feedback_test

// powVector is the token SolvePoW must produce for the body
// {"rating":"good","comment":"vector"}, timestamp 1800000000, 12 bits.
// deploy/feedback-worker/test/logic.test.ts holds the same value.
const powVector = "1:12:1800000000:498"
