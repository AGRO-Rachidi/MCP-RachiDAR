// « Afficher ce que je tape » : évite bien des erreurs de saisie. Rien n'est envoyé ni gardé.
document.addEventListener("DOMContentLoaded", function () {
  var caseVoir = document.getElementById("voir-mdp");
  if (!caseVoir) { return; }
  var champs = document.querySelectorAll('input[type="password"]');
  caseVoir.addEventListener("change", function () {
    champs.forEach(function (c) { c.type = caseVoir.checked ? "text" : "password"; });
  });
});
