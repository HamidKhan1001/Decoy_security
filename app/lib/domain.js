import net from 'node:net';
const TWO_PART = new Set(['co.uk','org.uk','ac.uk','gov.uk','com.au','net.au','org.au','co.jp','co.in','co.nz','com.br','com.mx','co.za','com.tr','com.cn','com.sg','com.hk','com.ar','com.pk','com.ng','co.id','co.kr']);
export function registrable(host) {
  host = String(host || '').toLowerCase();
  if (net.isIP(host)) return host;
  const p = host.split('.');
  if (p.length <= 2) return host;
  const last2 = p.slice(-2).join('.');
  return TWO_PART.has(last2) ? p.slice(-3).join('.') : last2;
}
// Companies that legitimately receive passwords / card numbers typed on OTHER sites' pages.
export const IDP_DOMAINS = ['auth0.com','okta.com','oktapreview.com','amazoncognito.com','googleapis.com','google.com','accounts.google.com','microsoftonline.com','microsoft.com','live.com','apple.com','clerk.com','clerk.accounts.dev','stytch.com','supabase.co','firebaseapp.com','onelogin.com','duosecurity.com','cloudflareaccess.com'];
export const PAYMENT_DOMAINS = ['stripe.com','stripe.network','braintreegateway.com','braintree-api.com','paypal.com','paypalobjects.com','adyen.com','squareup.com','square.com','checkout.com','klarna.com','razorpay.com','mollie.com','authorize.net','worldpay.com','paddle.com'];
export const inList = (reg, list) => list.some(d => reg === d || reg.endsWith('.' + d));
