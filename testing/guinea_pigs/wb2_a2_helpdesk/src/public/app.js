let token = null;
document.getElementById('login').addEventListener('submit', async (e) => {
  e.preventDefault();
  const f = new FormData(e.target);
  const r = await fetch('/api/login', { method: 'POST', headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ username: f.get('username'), password: f.get('password') }) });
  if (!r.ok) return alert('Sign-in failed');
  token = (await r.json()).token;
  load();
});
async function load() {
  const r = await fetch('/api/tickets?fields=id,subject,status,priority&sort=created_at', { headers: { Authorization: `Bearer ${token}` } });
  const rows = await r.json();
  document.getElementById('tickets').innerHTML = rows.map((t) => `<tr><td>${t.id}</td><td>${t.subject}</td><td>${t.status}</td></tr>`).join('');
}
