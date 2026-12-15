const crypto = require('crypto');
function f(x) {
    const re = /a\/b/;
    const s = `${crypto.createHash('md5').update(x).digest('hex')}`;
    return [re, s];
}
