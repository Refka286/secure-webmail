// RUM (Real User Monitoring) : mesure l'expérience réelle dans le navigateur avec la
// Navigation Timing API, puis l'envoie à POST /rum (=> métriques webmail_rum_*_seconds).
// Fichier statique servi par l'app : compatible avec la CSP stricte (script-src 'self').
(function () {
  "use strict";

  function send() {
    var nav = performance.getEntriesByType && performance.getEntriesByType("navigation")[0];
    var page = document.body && document.body.dataset.page;
    var tokenTag = document.querySelector('meta[name="csrf-token"]');
    if (!nav || !page || !tokenTag || nav.loadEventEnd <= 0) {
      return;
    }
    var payload = {
      page: page,                                   // endpoint Flask (ex. "mail.inbox")
      load: nav.loadEventEnd / 1000,                // chargement complet
      ttfb: nav.responseStart / 1000,               // premier octet reçu
      dom: nav.domContentLoadedEventEnd / 1000      // DOM prêt
    };
    fetch("/rum", {
      method: "POST",
      credentials: "same-origin",
      keepalive: true,
      headers: {
        "Content-Type": "application/json",
        "X-CSRFToken": tokenTag.content              // la route /rum reste protégée par CSRF
      },
      body: JSON.stringify(payload)
    }).catch(function () { /* la télémétrie ne doit jamais gêner l'utilisateur */ });
  }

  // loadEventEnd n'est renseigné qu'après la fin de l'événement load : on attend un tour.
  window.addEventListener("load", function () { setTimeout(send, 0); });
})();
