// =============================================================================
// MCP-RachiDAR : application du thème AVANT l'affichage (2026-12-15).
// Chargé dans <head> pour éviter un « flash » de la mauvaise couleur.
//
// Sécurité : le choix est gardé dans le navigateur (localStorage), jamais sur le
// serveur ; chaque valeur lue est vérifiée contre une liste fermée ou un format
// strict (#rrggbb) avant d'être utilisée. Une valeur trafiquée est ignorée.
// =============================================================================
"use strict";
(function () {
  const THEMES = ["auto", "clair", "sombre", "nuit", "sable", "contraste"];
  const TAILLES = ["normal", "grand", "tres-grand"];
  const COULEUR = /^#[0-9a-fA-F]{6}$/;
  const SOMBRES = ["sombre", "nuit", "contraste"];

  function lire() {
    let r = {};
    try { r = JSON.parse(localStorage.getItem("rachidar-apparence") || "{}") || {}; } catch (e) { r = {}; }
    return {
      theme: THEMES.includes(r.theme) ? r.theme : "auto",
      taille: TAILLES.includes(r.taille) ? r.taille : "normal",
      accent: COULEUR.test(r.accent || "") ? r.accent : ""
    };
  }

  // Luminance relative (WCAG 2.1) : sert à garantir un texte lisible sur l'accent.
  function luminance(hex) {
    const c = [1, 3, 5].map(i => parseInt(hex.slice(i, i + 2), 16) / 255)
      .map(v => (v <= 0.03928 ? v / 12.92 : Math.pow((v + 0.055) / 1.055, 2.4)));
    return 0.2126 * c[0] + 0.7152 * c[1] + 0.0722 * c[2];
  }
  function contraste(a, b) {
    const x = luminance(a), y = luminance(b);
    return (Math.max(x, y) + 0.05) / (Math.min(x, y) + 0.05);
  }
  // Rapproche une couleur du blanc (t>0) ou du noir (t<0), pas à pas.
  function melanger(hex, cible, t) {
    const a = [1, 3, 5].map(i => parseInt(hex.slice(i, i + 2), 16));
    const b = [1, 3, 5].map(i => parseInt(cible.slice(i, i + 2), 16));
    return "#" + a.map((v, i) => Math.round(v + (b[i] - v) * t).toString(16).padStart(2, "0")).join("");
  }

  function appliquer(choix) {
    const racine = document.documentElement;
    let theme = choix.theme;
    if (theme === "auto") {
      theme = window.matchMedia && window.matchMedia("(prefers-color-scheme: dark)").matches ? "sombre" : "clair";
    }
    racine.setAttribute("data-theme", theme);
    racine.setAttribute("data-taille", choix.taille);
    racine.style.removeProperty("--accent");
    racine.style.removeProperty("--accent-texte");
    racine.style.removeProperty("--sur-accent");
    // Le thème « contraste » garde ses couleurs : un accent libre pourrait le rendre illisible.
    if (choix.accent && theme !== "contraste") {
      // Les deux fonds du thème (page et cartes) : le lien doit rester lisible sur chacun.
      const FONDS = { clair: ["#ffffff", "#f4f6f9"], sombre: ["#161c25", "#0f141b"],
                      nuit: ["#0f213b", "#0a1628"], sable: ["#fffdf9", "#f7f2ea"] };
      const fonds = FONDS[theme] || FONDS.clair;
      const lisible = c => Math.min(contraste(c, fonds[0]), contraste(c, fonds[1])) >= 4.5;
      // Texte posé SUR l'accent : blanc ou noir, le plus lisible des deux.
      const sur = contraste(choix.accent, "#ffffff") >= contraste(choix.accent, "#000000") ? "#ffffff" : "#000000";
      // Accent utilisé COMME texte (liens) : éclairci ou foncé jusqu'à 4,5:1 (norme WCAG AA).
      let texte = choix.accent;
      const vers = SOMBRES.includes(theme) ? "#ffffff" : "#000000";
      for (let t = 0.1; !lisible(texte) && t <= 1.001; t += 0.1) texte = melanger(choix.accent, vers, t);
      racine.style.setProperty("--accent", choix.accent);
      racine.style.setProperty("--accent-texte", texte);
      racine.style.setProperty("--sur-accent", sur);
    }
  }

  window.RachidarApparence = {
    lire: lire,
    appliquer: appliquer,
    enregistrer: function (choix) {
      try { localStorage.setItem("rachidar-apparence", JSON.stringify(choix)); } catch (e) { /* navigation privée */ }
      appliquer(lire());
    },
    contraste: contraste
  };
  appliquer(lire());
  if (window.matchMedia) {
    window.matchMedia("(prefers-color-scheme: dark)").addEventListener("change", function () { appliquer(lire()); });
  }
})();
