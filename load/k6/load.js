// Test de charge du Webmail (k6) : montée progressive jusqu'à 60 utilisateurs virtuels.
// Lancé par scripts/demo-load.ps1 (service compose "k6", profil load).
//
// Parcours d'un utilisateur : boîte de réception -> lecture d'un mail -> recherche -> envoyés.
// Connexion : /login est limité à 5 tentatives/min par IP (Flask-Limiter). Comme tous les VUs
// partagent l'IP du conteneur k6, on se connecte UNE fois par compte dans setup() et chaque VU
// réutilise le cookie de session obtenu (comportement d'un utilisateur déjà connecté).
//
// Les métriques k6 sont envoyées à Prometheus (remote write) : visibles à côté des métriques
// serveur (CPU, RAM, latences) dans Grafana.
import http from 'k6/http';
import { check, sleep } from 'k6';

const BASE = __ENV.BASE_URL || 'http://webmail:8000';
const PASSWORD = __ENV.SEED_PASSWORD;
const USERS = ['alice', 'bob', 'admin'];

export const options = {
  scenarios: {
    load: {
      executor: 'ramping-vus',
      stages: [
        { duration: '30s', target: 10 },   // échauffement
        { duration: '1m30s', target: 30 }, // charge nominale
        { duration: '1m', target: 60 },    // pic
        { duration: '30s', target: 0 },    // retour au calme
      ],
    },
  },
  // Seuils = objectifs de service : k6 termine en échec (code 99) s'ils ne sont pas tenus.
  thresholds: {
    http_req_failed: ['rate<0.01'],         // moins de 1 % d'erreurs
    http_req_duration: ['p(95)<500'],       // p95 < 500 ms (même seuil que HighLatencyP95)
    checks: ['rate>0.99'],
  },
};

function csrf(html) {
  const m = /name="csrf_token" value="([^"]+)"/.exec(html);
  return m ? m[1] : '';
}

export function setup() {
  if (!PASSWORD) throw new Error('SEED_PASSWORD manquant');
  const jar = http.cookieJar();
  const sessions = [];
  for (const user of USERS) {
    jar.clear(BASE);
    const page = http.get(`${BASE}/login`);
    const res = http.post(`${BASE}/login`, { username: user, password: PASSWORD, csrf_token: csrf(page.body) });
    if (!check(res, { [`login ${user}`]: (r) => r.status === 200 && r.body.includes('Boîte de réception') })) {
      throw new Error(`connexion impossible pour ${user} (HTTP ${res.status})`);
    }
    sessions.push(jar.cookiesForURL(BASE).webmail_session[0]);
  }
  return { sessions };
}

export default function (data) {
  http.cookieJar().set(BASE, 'webmail_session', data.sessions[__VU % data.sessions.length]);

  const inbox = http.get(`${BASE}/inbox`, { tags: { name: 'inbox' } });
  check(inbox, { 'boîte de réception 200': (r) => r.status === 200 });
  sleep(0.5);

  const m = /href="\/mail\/(\d+)"/.exec(inbox.body || '');
  if (m) {
    const mail = http.get(`${BASE}/mail/${m[1]}`, { tags: { name: 'mail' } });
    check(mail, { 'lecture 200': (r) => r.status === 200 });
    sleep(0.5);
  }

  const search = http.get(`${BASE}/search?q=projet`, { tags: { name: 'search' } });
  check(search, { 'recherche 200': (r) => r.status === 200 });
  sleep(0.5);

  const sent = http.get(`${BASE}/sent`, { tags: { name: 'sent' } });
  check(sent, { 'envoyés 200': (r) => r.status === 200 });
  sleep(1);
}
