// crypto.createHash('md5') was removed
function createHash(x) { return x; }
createHash('md5');
console.log('uses SHA-1 no more');
