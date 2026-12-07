import * as cheerio from 'cheerio';

// Signature database. Only technologies observable from the outside can be detected —
// databases and private back-end runtimes are intentionally not guessed.
const S = (n, c, s, p, o) => ({ n, c, s, p, ...o });
const SIGS = [
  S('Cloudflare', 'CDN / WAF', 'cloudflare', 'Reverse proxy, CDN and DDoS/WAF protection', { h: { server: /cloudflare/i, 'cf-ray': /./ } }),
  S('Akamai', 'CDN / WAF', 'akamai', 'Global CDN and edge security', { h: { server: /akamai/i, 'x-akamai-transformed': /./ } }),
  S('Fastly', 'CDN', 'fastly', 'Edge cloud / CDN', { h: { 'x-served-by': /cache-/i, 'fastly-debug-digest': /./ } }),
  S('Amazon CloudFront', 'CDN', 'amazoncloudfront', 'AWS content delivery network', { h: { via: /cloudfront/i, 'x-amz-cf-id': /./ } }),
  S('Vercel', 'Hosting', 'vercel', 'Frontend hosting platform', { h: { server: /vercel/i, 'x-vercel-id': /./ } }),
  S('Netlify', 'Hosting', 'netlify', 'Static hosting platform', { h: { server: /netlify/i, 'x-nf-request-id': /./ } }),
  S('Google Frontend', 'Hosting', 'googlecloud', 'Google-operated web serving infrastructure', { h: { server: /^(gws|gse|esf|google frontend|ghs)$/i, via: /google/i } }),
  S('Nginx', 'Web server', 'nginx', 'High-performance web server and reverse proxy', { h: { server: /nginx\/?([\d.]+)?/i } }),
  S('Apache HTTP Server', 'Web server', 'apache', 'Widely used web server', { h: { server: /apache\/?([\d.]+)?/i } }),
  S('Microsoft IIS', 'Web server', null, 'Windows web server', { h: { server: /microsoft-iis\/?([\d.]+)?/i } }),
  S('LiteSpeed', 'Web server', 'litespeedtech', 'High-performance web server', { h: { server: /litespeed/i } }),
  S('Caddy', 'Web server', 'caddy', 'Web server with automatic HTTPS', { h: { server: /caddy/i } }),
  S('Express', 'Web framework', 'express', 'Node.js web framework', { h: { 'x-powered-by': /express/i } }),
  S('PHP', 'Language', 'php', 'Server-side scripting language', { h: { 'x-powered-by': /php\/?([\d.]+)?/i }, ck: /^PHPSESSID$/ }),
  S('ASP.NET', 'Web framework', 'dotnet', 'Microsoft web application framework', { h: { 'x-powered-by': /asp\.net/i, 'x-aspnet-version': /([\d.]+)/ }, ck: /^ASP\.NET_SessionId$/ }),
  S('Next.js', 'JavaScript framework', 'nextdotjs', 'React framework for server rendering', { h: { 'x-powered-by': /next\.js/i }, html: /__NEXT_DATA__|\/_next\/static\//, imp: ['React'] }),
  S('Nuxt', 'JavaScript framework', 'nuxtdotjs', 'Vue framework for server rendering', { html: /\/_nuxt\/|window\.__NUXT__/, imp: ['Vue.js'] }),
  S('React', 'JavaScript library', 'react', 'Component-based UI library', { html: /data-reactroot|react-dom|__REACT_DEVTOOLS_GLOBAL_HOOK__/i, src: /react(\.production|-dom)/i }),
  S('Angular', 'JavaScript framework', 'angular', 'TypeScript web application framework', { html: /\sng-version="([\d.]+)"|ng-app=/ }),
  S('Vue.js', 'JavaScript framework', 'vuedotjs', 'Progressive UI framework', { html: /\sdata-v-[a-f0-9]{6,}|data-vue-meta/i, src: /vue(\.runtime)?(\.global)?(\.prod)?\.js|vue@([\d.]+)/i }),
  S('Svelte', 'JavaScript framework', 'svelte', 'Compiler-based UI framework', { html: /class="[^"]*\bsvelte-[a-z0-9]{5,}/i }),
  S('jQuery', 'JavaScript library', 'jquery', 'DOM manipulation library', { src: /jquery[-.]?([\d.]+)?(\.min)?\.js/i }),
  S('Bootstrap', 'UI framework', 'bootstrap', 'CSS component framework', { src: /bootstrap[-@./]?([\d.]+)?.*\.(css|js)/i }),
  S('Tailwind CSS', 'UI framework', 'tailwindcss', 'Utility-first CSS framework', { src: /tailwind/i, html: /<style[^>]*>[^<]*tailwindcss v([\d.]+)/i }),
  S('WordPress', 'CMS', 'wordpress', 'Content management system', { html: /\/wp-content\/|\/wp-includes\//i, meta: { generator: /wordpress\s*([\d.]+)?/i }, imp: ['PHP'] }),
  S('Shopify', 'E-commerce', 'shopify', 'Hosted e-commerce platform', { html: /cdn\.shopify\.com/i, h: { 'x-shopify-stage': /./ } }),
  S('Wix', 'Website builder', 'wix', 'Hosted website builder', { html: /static\.parastorage\.com|wixstatic\.com/i }),
  S('Squarespace', 'Website builder', 'squarespace', 'Hosted website builder', { html: /static1\.squarespace\.com|squarespace-cdn/i }),
  S('Drupal', 'CMS', 'drupal', 'Content management system', { h: { 'x-generator': /drupal ?([\d.]+)?/i }, meta: { generator: /drupal ?([\d.]+)?/i } }),
  S('Joomla', 'CMS', 'joomla', 'Content management system', { meta: { generator: /joomla!? ?([\d.]+)?/i } }),
  S('Laravel', 'Web framework', 'laravel', 'PHP web framework', { ck: /^laravel_session$/i, imp: ['PHP'] }),
  S('Django', 'Web framework', 'django', 'Python web framework', { ck: /^csrftoken$/ }),
  S('Ruby on Rails', 'Web framework', 'rubyonrails', 'Ruby web framework', { h: { 'x-runtime': /^[\d.]+$/ }, meta: { 'csrf-param': /authenticity_token/ } }),
  S('Gatsby', 'Static site generator', 'gatsby', 'React static site generator', { meta: { generator: /gatsby ?([\d.]+)?/i } }),
  S('Hugo', 'Static site generator', 'hugo', 'Static site generator', { meta: { generator: /hugo ?([\d.]+)?/i } }),
  S('Google Analytics', 'Analytics', 'googleanalytics', 'Web analytics', { src: /google-analytics\.com\/(analytics|ga)\.js|googletagmanager\.com\/gtag\/js/i }),
  S('Google Tag Manager', 'Tag manager', 'googletagmanager', 'Tag management', { src: /googletagmanager\.com\/gtm\.js/i }),
  S('Google Fonts', 'Fonts', 'googlefonts', 'Hosted web fonts', { src: /fonts\.googleapis\.com/i }),
  S('Font Awesome', 'Icons', 'fontawesome', 'Icon toolkit', { src: /font-?awesome|fa-(solid|brands)/i }),
  S('reCAPTCHA', 'Security', 'google', 'Bot protection', { src: /google\.com\/recaptcha|gstatic\.com\/recaptcha/i }),
  S('hCaptcha', 'Security', 'hcaptcha', 'Bot protection', { src: /hcaptcha\.com/i }),
];

export function detectTechnologies({ headers, cookies, html }) {
  const $ = cheerio.load(html || '');
  const meta = {};
  $('meta[name]').each((_, el) => { meta[($(el).attr('name') || '').toLowerCase()] = $(el).attr('content') || ''; });
  const assets = [
    ...$('script[src]').map((_, e) => $(e).attr('src')).get(),
    ...$('link[href]').map((_, e) => $(e).attr('href')).get(),
  ];
  const cookieNames = cookies.map((c) => c.split('=')[0].trim());
  const found = new Map();

  const test = (sig) => {
    let hit = false, version = null;
    const grab = (m) => { hit = true; if (m) version = version || m.slice(1).find(Boolean) || null; };
    for (const [k, re] of Object.entries(sig.h || {})) { const v = headers[k]; const m = v && re.exec(v); if (m) grab(m); }
    if (sig.html) { const m = sig.html.exec(html || ''); if (m) grab(m); }
    if (sig.src) for (const a of assets) { const m = sig.src.exec(a); if (m) { grab(m); break; } }
    if (sig.ck && cookieNames.some((n) => sig.ck.test(n))) grab();
    for (const [k, re] of Object.entries(sig.meta || {})) { const m = meta[k] && re.exec(meta[k]); if (m) grab(m); }
    return hit ? version : undefined;
  };

  for (const sig of SIGS) {
    const v = test(sig);
    if (v !== undefined) found.set(sig.n, { name: sig.n, category: sig.c, slug: sig.s, purpose: sig.p, version: v, via: 'detected' });
  }
  for (const sig of SIGS) for (const imp of sig.imp || [])
    if (found.has(sig.n) && !found.has(imp)) {
      const t = SIGS.find((x) => x.n === imp);
      found.set(imp, { name: imp, category: t.c, slug: t.s, purpose: t.p, version: null, via: `implied by ${sig.n}` });
    }
  return [...found.values()];
}
