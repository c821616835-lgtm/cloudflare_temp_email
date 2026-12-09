// Storage is populated before the app store reads it. The values are
// placeholders so the test can see whether page script can read them.
const params = new URLSearchParams(location.search);
const mailCase = params.get('case') === 'forward' ? 'forward' : 'reply';

localStorage.setItem('jwt', 'mailbox-credential-placeholder');
localStorage.setItem('adminAuth', 'admin-auth-placeholder');
localStorage.setItem('preferShowTextMail', mailCase === 'forward' ? 'true' : 'false');
sessionStorage.removeItem('sendMailModel');
sessionStorage.removeItem('indexTab');

window.__xssFired = false;
window.__stolenJwt = null;
window.__stolenAdmin = null;
window.__mailCase = mailCase;

await import('./boot.js');
