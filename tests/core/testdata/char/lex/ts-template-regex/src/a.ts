import crypto from 'crypto';
function f(x: string) {
    const re = /a\/b/;
    const s = `${crypto.createHash('md5').update(x).digest('hex')}`;
    return [re, s];
}
