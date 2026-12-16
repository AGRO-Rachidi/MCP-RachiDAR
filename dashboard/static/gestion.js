// =============================================================================
// MCP-RachiDAR : ce qui se faisait en ligne de commande, par clic (2026-12-16).
// Chargé AVANT app.js, qui fournit esc(), envoyer() et l'écouteur unique des clics.
// Règle : tout texte venu des données passe par esc() ou textContent, jamais autrement.
// =============================================================================
"use strict";
const ROLE=document.body.dataset.role,MOI=document.body.dataset.utilisateur;
const EST_ADMIN=ROLE==="administrateur",EST_ANALYSTE=ROLE!=="lecteur";
const $=id=>document.getElementById(id);
const lire=async url=>(await fetch(url)).json();
const jour=d=>d?new Date(d).toLocaleDateString("fr-FR",{day:"numeric",month:"long",year:"numeric"}):"";
const heure=d=>d?new Date(d).toLocaleString("fr-FR",{dateStyle:"long",timeStyle:"short"}):"";

// --- Fenêtre de question, unique pour tout l'outil -----------------------------------
// options : titre, texte, champs [{nom,libelle,type,requis,valeur,aide,choix}], bouton, danger,
// confirmation (demande le mot de passe si le serveur l'exige), envoi(valeurs) -> réponse.
// Rend la réponse du serveur, ou null si la personne annule. Une erreur reste DANS la
// fenêtre, en rouge, sans perdre ce qui a été tapé.
let fermerQuestion=null,focusAvant=null;
function poserQuestion(o){
  return new Promise(resolve=>{
    if(fermerQuestion)fermerQuestion(null);
    focusAvant=document.activeElement;
    const form=$("m-form"),zone=$("m-champs"),err=$("m-erreur"),btn=$("m-btn");
    $("m-titre").textContent=o.titre;$("m-texte").textContent=o.texte||"";
    btn.textContent=o.bouton||"Confirmer";btn.className="btn "+(o.danger?"btn-danger":"btn-principal");btn.disabled=false;
    zone.replaceChildren(...(o.champs||[]).map(creerChamp));err.hidden=true;
    const fini=v=>{$("modal").classList.remove("visible");form.onsubmit=null;fermerQuestion=null;
      zone.replaceChildren();if(focusAvant)focusAvant.focus();resolve(v);};
    fermerQuestion=fini;
    const dire=t=>{err.textContent=t;err.hidden=!t;};
    form.onsubmit=async e=>{
      e.preventDefault();dire("");btn.disabled=true;
      const v=Object.fromEntries(new FormData(form).entries());
      try{
        if(v._mdp!==undefined){
          const c=await envoyer("/api/confirmer",{mot_de_passe:v._mdp});
          if(!c.succes){dire(c.message);btn.disabled=false;form.elements._mdp.select();return;}
          form.elements._mdp.closest(".champ").remove();delete v._mdp;
        }
        const d=await o.envoi(v);
        if(d.confirmation){                       // le serveur veut le mot de passe
          if(!form.elements._mdp)zone.append(creerChamp({nom:"_mdp",type:"password",libelle:"Votre mot de passe, pour confirmer",requis:true}));
          form.elements._mdp.focus();btn.disabled=false;return;
        }
        if(!d.succes){dire(d.message||"Cela n'a pas marché.");btn.disabled=false;return;}
        fini(d);
      }catch(x){dire("L'outil n'a pas répondu. Est-il toujours ouvert ?");btn.disabled=false;}
    };
    $("modal").classList.add("visible");
    (zone.querySelector("input,select,textarea")||btn).focus();
  });
}
function creerChamp(c){
  const d=document.createElement("div"),l=document.createElement("label"),id="champ-"+c.nom;
  d.className="champ";l.htmlFor=id;l.textContent=c.libelle;
  let i;
  if(c.choix){i=document.createElement("select");
    for(const [v,t] of c.choix){const x=document.createElement("option");x.value=v;x.textContent=t;i.append(x);}
  }else if(c.type==="long"){i=document.createElement("textarea");i.rows=3;}
  else{i=document.createElement("input");i.type=c.type||"text";if(c.type==="password")i.autocomplete="current-password";}
  i.id=id;i.name=c.nom;i.required=!!c.requis;if(c.valeur!==undefined&&c.valeur!==null)i.value=c.valeur;
  if(i.tagName!=="SELECT")i.maxLength=c.max||2000;
  d.append(l,i);
  if(c.aide){const a=document.createElement("small");a.id=id+"-aide";a.textContent=c.aide;i.setAttribute("aria-describedby",a.id);d.append(a);}
  return d;
}
function agir(url,corps){return envoyer(url,corps);}
function informer(titre,texte,code){
  const p=poserQuestion({titre,texte,bouton:"C'est noté",envoi:async()=>({succes:true})});
  if(code){const c=document.createElement("div");c.className="code-secours";c.textContent=code;$("m-champs").append(c);}
  return p;
}
document.addEventListener("keydown",e=>{
  if(!$("modal").classList.contains("visible"))return;
  if(e.key==="Escape"&&fermerQuestion)fermerQuestion(null);
  if(e.key==="Tab"){                              // le clavier ne sort pas de la fenêtre
    const f=[...$("m-form").querySelectorAll("input,select,textarea,button")].filter(x=>!x.disabled);
    if(e.shiftKey&&document.activeElement===f[0]){e.preventDefault();f.at(-1).focus();}
    else if(!e.shiftKey&&document.activeElement===f.at(-1)){e.preventDefault();f[0].focus();}
  }
});

// --- D'où viennent les résultats affichés ----------------------------------------------
async function chargerOrigine(){
  const b=$("bandeau-origine");
  try{
    const o=await lire("/api/origine");
    b.hidden=true;b.className="bandeau";
    let t="";
    if(o.source==="demonstration"){
      b.classList.add("demo");
      t="<strong>Ceci est la démonstration</strong> : un trafic de laboratoire, pas votre réseau."+(o.a_part?' <button type="button" class="btn-sec" data-action="vraisResultats">Revenir à mes résultats</button>':"");
    }else if(o.source==="analyse"||o.source==="direct"){
      t=(o.source==="direct"?"Surveillance en direct de ":"Résultats de ")+"<strong>"+esc(o.fichier)+"</strong>, "+esc(heure(o.date))+". "+
        (o.politique?"Comparés à votre liste de serveurs autorisés.":"<strong>Aucune liste de serveurs autorisés</strong> : les serveurs inconnus ne sont pas signalés.");
      const n=(o.attentions||[]).length,m=(o.changements||[]).length;
      if(m)t+="<details><summary>"+m+" changement(s) de la liste depuis l'analyse précédente</summary><ul>"+o.changements.map(x=>"<li>"+esc(x)+"</li>").join("")+"</ul></details>";
      if(n){b.classList.add("attention");t+="<details><summary>"+n+" réglage(s) affaiblissent la détection</summary><ul>"+o.attentions.map(x=>"<li>"+esc(x)+"</li>").join("")+"</ul></details>";}
    }
    if(t){b.innerHTML=t;b.hidden=false;}
    return o;
  }catch(e){return {};}
}

// --- Accueil -----------------------------------------------------------------------------
const chargeurs={accueil:chargerAccueil,politique:chargerPolitique,reglages:chargerReglages,comptes:chargerComptes};
async function chargerAccueil(){
  const z=$("etat-general");
  try{
    const [a,s]=await Promise.all([lire("/api/accueil"),lire("/api/stats")]);
    const graves=s.alertes_critiques+s.alertes_hautes,src=a.origine.source;
    let ton="ok",titre,texte;
    if(src==="aucune"){ton="neutre";titre="Prêt à commencer";texte="Aucune analyse n'a encore été faite. Essayez la démonstration : elle dure quelques secondes.";}
    else if(graves){ton="grave";titre=graves+(graves>1?" points graves":" point grave")+" à regarder";texte="Commencez par le premier de la liste : chaque point dit quoi faire.";}
    else if(s.constats+s.alertes_client){ton="moyen";titre=(s.constats+s.alertes_client)+" point(s) à regarder, rien de grave";texte="Prenez le temps de les lire.";}
    else{titre="Rien trouvé dans ce que l'outil a pu lire";texte="Cela ne prouve pas qu'il n'y a rien : voyez plus bas ce que l'outil ne voit pas.";}
    z.className="card etat "+ton;z.innerHTML="<h2>"+esc(titre)+"</h2><p>"+esc(texte)+"</p>";
    etapeSuivante(a);suivreDirect();
    if(a.analyse.en_cours)suivreAnalyse();
  }catch(e){z.className="card etat neutre";z.textContent="L'outil ne répond pas. Relancez-le par son icône.";}
}
function etapeSuivante(a){
  const z=$("prochaine-etape"),e=[];
  if(a.origine.source==="aucune")e.push(["Regardez la démonstration","Vous saurez à quoi ressemble un résultat."]);
  if(!a.politique&&EST_ADMIN)e.push(["Dites ce qui est autorisé chez vous","Page « Ce qui est autorisé ». Sans cette liste, l'outil ne peut pas reconnaître un serveur inconnu."]);
  if(a.comptes<2&&EST_ADMIN)e.push(["Ajoutez une deuxième personne","Page « Comptes ». Les décisions graves se prennent à deux."]);
  if(a.usage==="serveur")e.push(["Branchez la surveillance continue","Sur un ordinateur avec écran : bouton « Surveiller en direct ». Sur un serveur sans écran : ./mcp-rachidar surveiller, suivi du nom de la carte réseau, dans un terminal."]);
  if(a.usage==="zeek")e.push(["Branchez votre Zeek","Le guide docs/ZEEK.md donne les étapes."]);
  z.hidden=!e.length;
  z.innerHTML="<h3>Pour aller plus loin</h3><ol>"+e.map(x=>"<li><strong>"+esc(x[0])+".</strong> "+esc(x[1])+"</li>").join("")+"</ol>";
}
function montrerProgression(t,erreur){const p=$("progression");p.hidden=false;p.className="progression"+(erreur?" echec":"");p.innerHTML=(erreur?"":'<span class="spinner"></span> ')+esc(t);}
let suivi=null;
function suivreAnalyse(){
  if(suivi)return;
  montrerProgression("Analyse en cours… Vous pouvez continuer à utiliser la page.");
  suivi=setInterval(async()=>{
    let e;try{e=await lire("/api/analyse");}catch(x){return;}
    if(e.en_cours)return;
    clearInterval(suivi);suivi=null;
    if(!e.succes){montrerProgression(e.message,true);return;}
    $("progression").hidden=true;alertesOk=false;
    await chargerOrigine();chargerStats();chargerAccueil();allerVers("alertes");
  },1500);
}
// --- Surveillance en direct ----------------------------------------------------------------
let directTimer=null,directActif=false;
async function suivreDirect(){
  clearTimeout(directTimer);
  let d;try{d=await lire("/api/surveillance");}catch(x){return;}
  const p=$("direct"),avant=directActif;directActif=d.active;p.hidden=!d.active;
  if(d.active){
    p.className="progression";
    p.innerHTML='<span class="spinner"></span> '+(d.capture?"<strong>Surveillance en cours</strong> sur "+esc(d.interface)+", depuis le "+esc(heure(d.depuis))+". Les résultats arrivent toutes les 30 secondes environ."
      :"<strong>En attente de votre permission.</strong> Tapez le mot de passe de l'ordinateur dans la fenêtre du système (elle est parfois derrière celle-ci).")
      +(EST_ADMIN?' <button type="button" class="btn-sec" data-action="arreterDirect">Arrêter</button>':"");
    directTimer=setTimeout(async()=>{await suivreDirect();if(d.capture){chargerOrigine();chargerStats();}},d.capture?10000:1500);
  }else if(avant){
    if(d.erreur)montrerProgression(d.erreur,true);
    alertesOk=false;await chargerOrigine();chargerStats();chargerAccueil();
  }
}
async function surveiller(){
  const d=await lire("/api/surveillance");
  if(d.active)return informer("Déjà en cours","La surveillance tourne sur "+d.interface+".");
  if(d.empechement)return informer("Pas possible d'ici",d.empechement);
  const oui=[["","Choisissez"],["oui","Oui"],["non","Non"]];
  const r=await poserQuestion({titre:"Surveiller en direct",bouton:"Commencer",
    texte:"Une machine ordinaire ne voit que SON propre trafic. Pour voir tout un réseau, il faut un port miroir (guide, partie 4). Votre ordinateur va demander votre mot de passe dans sa propre fenêtre : l'outil ne le voit pas.",
    champs:[{nom:"carte",libelle:"Carte réseau à écouter",choix:d.cartes.map(c=>[c.nom,c.titre+" : "+c.nom])},
      {nom:"accord",libelle:"Avez-vous l'accord écrit du propriétaire de ce réseau ?",choix:oui,aide:"Ces trois réponses sont datées et gardées. Déjà données pour cette carte, elles ne sont pas exigées."},
      {nom:"informes",libelle:"Les personnes qui l'utilisent sont-elles informées ?",choix:oui},
      {nom:"duree",libelle:"Savez-vous combien de temps vous garderez les résultats ?",choix:oui,aide:"90 jours au plus sont conseillés (page Réglages)."}],
    envoi:v=>agir("/api/surveillance/demarrer",v)});
  if(r){directActif=true;$("progression").hidden=true;suivreDirect();}
}
async function arreterDirect(){
  const r=await poserQuestion({titre:"Arrêter la surveillance ?",texte:"Plus rien ne sera vu jusqu'au prochain démarrage. Les résultats déjà trouvés restent.",bouton:"Arrêter",envoi:()=>agir("/api/surveillance/arreter",{})});
  if(r)suivreDirect();
}
function allerVers(s){document.querySelector('.tab[data-s="'+s+'"]').click();window.scrollTo(0,0);}
function deposer(f){
  if(!f)return;
  if(f.size>500*1024*1024){montrerProgression("Cette capture est trop grosse : 500 Mo au plus.",true);return;}
  // XMLHttpRequest et non fetch : lui seul dit où en est l'envoi d'un gros fichier.
  const x=new XMLHttpRequest();
  x.open("POST","/api/analyse?nom="+encodeURIComponent(f.name));
  x.setRequestHeader("X-CSRF-Token",JETON_CSRF);x.setRequestHeader("Content-Type","application/octet-stream");
  x.upload.onprogress=e=>{if(e.lengthComputable)montrerProgression("Lecture du fichier : "+Math.round(100*e.loaded/e.total)+" %");};
  x.onload=()=>{
    if(x.status===401){location.href="/connexion";return;}
    let d={};try{d=JSON.parse(x.responseText);}catch(e){}
    if(d.succes)suivreAnalyse();else montrerProgression(d.message||"Le fichier n'a pas pu être reçu.",true);
  };
  x.onerror=()=>montrerProgression("L'envoi s'est interrompu. Recommencez.",true);
  x.send(f);
}
if($("zone-depot")){
  const z=$("zone-depot");
  $("fichier-capture").addEventListener("change",e=>{deposer(e.target.files[0]);e.target.value="";});
  z.addEventListener("dragover",e=>{e.preventDefault();z.classList.add("survol");});
  z.addEventListener("dragleave",()=>z.classList.remove("survol"));
  z.addEventListener("drop",e=>{e.preventDefault();z.classList.remove("survol");deposer(e.dataTransfer.files[0]);});
  // Un fichier lâché à côté de la zone ne doit pas faire quitter la page.
  for(const n of ["dragover","drop"])window.addEventListener(n,e=>e.preventDefault());
}

// --- Points à regarder : avis et décisions ------------------------------------------------
function avisConstats(d){
  let t="";
  for(const i of d.inondations||[])t+='<div class="avis grave"><strong>'+esc(i.serveurs)+" serveurs inconnus sur une seule machine ("+esc(i.machine)+").</strong> C'est anormal en soi : quelqu'un cherche peut-être à noyer un vrai problème dans la masse. Regardez cette machine d'abord.</div>";
  if(d.total>d.constats.length)t+='<div class="avis"><strong>'+d.constats.length+" points affichés sur "+d.total+'.</strong> <button type="button" class="btn-sec" data-action="toutVoir">Tout afficher</button></div>';
  return t;
}
function blocDecision(k){
  const d=k.decision;let t="";
  if(d){
    if(d.perimee)t+='<div class="decision perimee">'+esc(d.perimee)+" (décision de "+esc(d.auteur)+", "+esc(jour(d.date))+")</div>";
    else if(d.etat==="proposee")t+='<div class="decision attente">'+esc(d.auteur)+" propose de le déclarer normal : « "+esc(d.commentaire||"")+" ». Un autre administrateur doit valider."+(EST_ADMIN&&d.auteur!==MOI?' <button type="button" class="btn-sec" data-action="validerDecision" data-id="'+esc(d.id)+'">Valider</button>':"")+"</div>";
    else t+='<div class="decision">'+(d.genre==="regle"?"Réglé":"Normal chez nous")+" selon "+esc(d.auteur)+", "+esc(jour(d.date))+(d.expire?", jusqu'au "+esc(jour(d.expire)):"")+(d.commentaire?" : « "+esc(d.commentaire)+" »":"")+(d.sans_seconde_personne?" (aucune seconde personne pour valider)":"")+"</div>";
  }
  if(!EST_ANALYSTE)return t;
  if(d&&!d.perimee)return t+'<div class="boutons-constat"><button type="button" class="btn-sec" data-action="annulerDecision" data-id="'+esc(d.id)+'">Annuler cette décision</button></div>';
  t+='<div class="boutons-constat">';
  if(k.probleme==="SERVEUR_NON_DECLARE"&&EST_ADMIN)t+='<button type="button" class="btn-sec" data-action="declarerDepuis" data-cible="'+esc(k.cible)+'" data-outils="'+esc((k.outils_listes||[]).join("\n"))+'">Autoriser ce serveur…</button>';
  t+='<button type="button" class="btn-sec" data-action="decider" data-genre="regle" data-id="'+esc(k.id)+'" data-titre="'+esc(k.libelle)+'" data-cible="'+esc(k.cible)+'">C\'est réglé</button>';
  if(k.normal_possible)t+='<button type="button" class="btn-sec" data-action="decider" data-genre="normal" data-id="'+esc(k.id)+'" data-titre="'+esc(k.libelle)+'" data-cible="'+esc(k.cible)+'">C\'est normal chez nous</button>';
  return t+"</div>";
}
async function decider(d){
  const normal=d.genre==="normal",infos=await lire("/api/decisions");
  const r=await poserQuestion({
    titre:normal?"C'est normal chez nous":"C'est réglé",
    texte:d.titre+" ("+d.cible+"). "+(normal?"Le point quitte la liste pour un temps limité. Il revient s'il s'aggrave ou si quelque chose change.":"Le point quitte la liste. Si l'outil le revoit, il reviendra tout seul."),
    champs:normal?[
      {nom:"motif",libelle:"Pourquoi ?",choix:infos.motifs},
      {nom:"responsable",libelle:"Qui en est responsable ?",requis:true,aide:infos.seul?"La personne à prévenir en cas de problème.":"Une autre personne que vous.",max:80},
      {nom:"commentaire",libelle:"Comment l'avez-vous vérifié ?",type:"long",aide:"Exemple : confirmé au téléphone par le chef d'atelier.",max:300},
      {nom:"jours",libelle:"Pendant combien de jours ?",type:"number",valeur:30,aide:"90 au plus."}]
      :[{nom:"commentaire",libelle:"Qu'avez-vous fait ?",type:"long",requis:true,aide:"Exemple : jeton exigé depuis ce matin, vérifié avec le responsable.",max:300}],
    bouton:"Enregistrer",envoi:v=>agir("/api/decisions",{constat:d.id,genre:d.genre,...v})});
  if(r){chargerAlertes();chargerStats();}
}

// --- Ce qui est autorisé ----------------------------------------------------------------------
let politique=null;
async function chargerPolitique(){
  const z=$("politique-liste");
  politique=await lire("/api/politique");
  $("politique-messages").innerHTML=politique.messages.map(m=>'<div class="avis">'+esc(m)+"</div>").join("");
  z.innerHTML=politique.serveurs.length?politique.serveurs.map((s,i)=>'<div class="card fiche"><div><h3>'+esc(s.nom||"sans nom")+'</h3><p class="mono">'+esc(s.ip||(s.noms_dns||[]).join(", "))+(s.port?":"+esc(s.port):" (tous les ports)")+"</p><p>Responsable : "+esc(s.responsable||"non indiqué")+"<br>Outils permis : "+(esc((s.outils_autorises||[]).join(", "))||"aucun")+"</p></div>"+
    (EST_ADMIN?'<div class="boutons-constat"><button type="button" class="btn-sec" data-action="modifierServeur" data-rang="'+i+'">Modifier</button><button type="button" class="btn-sec" data-action="retirerServeur" data-rang="'+i+'">Retirer</button></div>':"")+"</div>").join("")
    :'<div class="card empty">Aucun serveur autorisé pour l\'instant : tout serveur MCP vu sera signalé. C\'est un bon point de départ.</div>';
  const d=await lire("/api/decisions");
  $("decisions-liste").innerHTML=d.decisions.length?d.decisions.map(x=>'<div class="card fiche"><div><h3>'+esc(x.libelle)+'</h3><p class="mono">'+esc(x.cible)+"</p><p>"+(x.genre==="regle"?"Réglé":x.etat==="proposee"?"<strong>En attente d'une seconde personne</strong>":"Normal jusqu'au "+esc(jour(x.expire)))+", par "+esc(x.auteur)+(x.valide_par?", validé par "+esc(x.valide_par):"")+"<br>"+esc(x.commentaire||"")+'</p></div>'+
    (EST_ANALYSTE?'<div class="boutons-constat">'+(x.etat==="proposee"&&EST_ADMIN&&x.auteur!==MOI?'<button type="button" class="btn-sec" data-action="validerDecision" data-id="'+esc(x.id)+'">Valider</button>':"")+'<button type="button" class="btn-sec" data-action="annulerDecision" data-id="'+esc(x.id)+'">Annuler</button></div>':"")+"</div>").join("")
    :'<div class="card empty">Aucune décision en cours.</div>';
}
async function formulaireServeur(s,rang,titre){
  const r=await poserQuestion({
    titre,texte:"Parlez d'abord au responsable : un serveur ajouté ici n'est plus signalé.",
    champs:[
      {nom:"nom",libelle:"Nom",requis:true,valeur:s.nom,aide:"Exemple : capteurs de l'atelier",max:80},
      {nom:"ip",libelle:"Adresse IP",valeur:s.ip,aide:"Recommandé si elle ne change pas. Exemple : 10.0.0.15"},
      {nom:"port",libelle:"Port",valeur:s.port,aide:"Vide : tous les ports de cette machine (déconseillé)."},
      {nom:"noms_dns",libelle:"Noms DNS",valeur:(s.noms_dns||[]).join(", "),aide:"Facultatif. Séparés par des virgules."},
      {nom:"responsable",libelle:"Responsable",requis:true,valeur:s.responsable,aide:"Pas la personne qui demande l'autorisation.",max:80},
      {nom:"outils_autorises",libelle:"Outils permis, un par ligne",type:"long",valeur:(s.outils_autorises||[]).join("\n"),aide:"Tout autre outil appelé sera signalé. Enlevez ceux qui ne servent pas."},
      {nom:"sorties_autorisees",libelle:"Destinations permises, une par ligne",type:"long",valeur:(s.sorties_autorisees||[]).map(x=>(String(x.ip||x.hote).includes(":")?"["+x.ip+"]":x.ip||x.hote)+":"+x.port).join("\n"),aide:"Les machines que ce serveur peut contacter. Exemple : 10.0.0.20:443"}],
    bouton:"Enregistrer",envoi:v=>agir("/api/politique/serveur",{...v,rang,ancien_nom:s.nom})});
  if(r){chargerPolitique();if((r.attentions||[]).length)informer("Enregistré, mais attention",r.attentions.join(" "));}
}

// --- Réglages ------------------------------------------------------------------------------------
async function chargerReglages(){
  const p=await lire("/api/politique");
  $("reglages-liste").innerHTML=p.reglages.map(r=>{
    const v=Array.isArray(r.valeur)?r.valeur.join(", "):r.valeur,c=Array.isArray(r.conseil)?r.conseil.join(", "):r.conseil;
    return'<div class="card fiche"><div><h3>'+esc(r.titre)+"</h3><p>"+esc(r.texte)+'</p><p>Valeur : <strong>'+(esc(v)||"aucune")+"</strong>"+(r.modifie?' <span class="badge b-orange">modifiée</span> conseillée : '+(esc(c)||"aucune"):' <span class="badge b-grey">conseillée</span>')+"</p></div>"+
      (EST_ADMIN?'<div class="boutons-constat"><button type="button" class="btn-sec" data-action="changerReglage" data-numero="'+r.numero+'" data-titre="'+esc(r.titre)+'" data-texte="'+esc(r.texte)+'" data-type="'+esc(r.type)+'" data-valeur="'+esc(v)+'">Changer</button>'+(r.modifie?'<button type="button" class="btn-sec" data-action="retablirReglage" data-numero="'+r.numero+'" data-titre="'+esc(r.titre)+'" data-conseil="'+esc(c)+'">Rétablir</button>':"")+"</div>":"")+"</div>";
  }).join("");
}

// --- Comptes -----------------------------------------------------------------------------------------
const ROLES=[["lecteur","Lecteur : regarde"],["analyste","Analyste : analyse et décide"],["administrateur","Administrateur : gère aussi la politique et les comptes"]];
const CONSIGNE_CODE=" Donnez ce code à la personne, en main propre ou par téléphone. Sur la page de connexion, elle clique « Mot de passe oublié ? », entre ce code et choisit son mot de passe. Il ne sert qu'une fois.";
async function chargerComptes(){
  const d=await lire("/api/comptes");
  $("comptes-liste").innerHTML=d.comptes.map(c=>'<div class="card fiche"><div><h3>'+esc(c.nom)+(c.nom===d.moi?" (vous)":"")+"</h3><p>"+esc(c.role)+(c.secours?"":" &middot; aucun code de secours")+"</p></div>"+
    (c.nom===d.moi?"":'<div class="boutons-constat"><button type="button" class="btn-sec" data-action="roleCompte" data-nom="'+esc(c.nom)+'" data-role="'+esc(c.role)+'">Changer le rôle</button><button type="button" class="btn-sec" data-action="reinitCompte" data-nom="'+esc(c.nom)+'">Mot de passe perdu</button><button type="button" class="btn-sec" data-action="supprimerCompte" data-nom="'+esc(c.nom)+'">Supprimer</button></div>')+"</div>").join("");
}

// --- Table des actions, lue par l'écouteur unique d'app.js ----------------------------------------------
const actionsGestion={
  aller:d=>allerVers(d.vers),
  fermerModal:()=>{if(fermerQuestion)fermerQuestion(null);},
  surveiller,arreterDirect,
  lancerDemo:async()=>{const d=await envoyer("/api/demo",{});if(d.succes)suivreAnalyse();else montrerProgression(d.message,true);},
  vraisResultats:async()=>{await envoyer("/api/vue",{vue:"reelle"});location.reload();},
  exporter:async()=>{
    const r=await poserQuestion({titre:"Exporter les résultats",texte:"Le fichier contient les adresses des postes. Ne l'utilisez pas pour sanctionner une personne : une adresse n'est pas une personne.",
      champs:[{nom:"motif",libelle:"Pourquoi cet export ?",requis:true,max:200}],bouton:"Exporter",
      envoi:async v=>{
        if(v.motif.trim().length<5)return{succes:false,message:"Dites-le en quelques mots."};
        const x=await fetch("/api/export/alertes.csv?motif="+encodeURIComponent(v.motif));
        if(!x.ok)return x.json();
        const a=document.createElement("a");a.href=URL.createObjectURL(await x.blob());a.download="mcp-rachidar-alertes.csv";a.click();
        setTimeout(()=>URL.revokeObjectURL(a.href),10000);return{succes:true};
      }});
    return r;},
  decider,
  validerDecision:async d=>{const r=await poserQuestion({titre:"Valider cette décision ?",texte:"Vous confirmez, comme seconde personne, que ce point est normal. Votre nom sera noté.",bouton:"Valider",envoi:()=>agir("/api/decisions/valider",{id:d.id})});if(r)rafraichirDecisions();},
  annulerDecision:async d=>{const r=await poserQuestion({titre:"Annuler cette décision ?",texte:"Le point reviendra dans la liste.",bouton:"Annuler la décision",envoi:()=>agir("/api/decisions/annuler",{id:d.id})});if(r)rafraichirDecisions();},
  nouveauServeur:()=>formulaireServeur({},null,"Autoriser un serveur"),
  modifierServeur:d=>formulaireServeur(politique.serveurs[+d.rang],+d.rang,"Modifier ce serveur"),
  declarerDepuis:d=>{const i=d.cible.lastIndexOf(":");formulaireServeur({ip:d.cible.slice(0,i).replace(/^\[|\]$/g,""),port:d.cible.slice(i+1),outils_autorises:d.outils?d.outils.split("\n"):[]},null,"Autoriser ce serveur");},
  retirerServeur:async d=>{const s=politique.serveurs[+d.rang];
    const r=await poserQuestion({titre:"Retirer « "+s.nom+" » ?",texte:"Il sera signalé dès la prochaine analyse s'il est encore là.",bouton:"Retirer",danger:true,envoi:()=>agir("/api/politique/retirer",{rang:+d.rang,nom:String(s.nom)})});if(r)chargerPolitique();},
  changerReglage:async d=>{const r=await poserQuestion({titre:d.titre,texte:d.texte,champs:[{nom:"valeur",libelle:d.type==="liste"?"Valeurs, séparées par des virgules":"Valeur",valeur:d.valeur,type:d.type==="liste"?"text":"number"}],bouton:"Enregistrer",envoi:v=>agir("/api/politique/reglage",{numero:+d.numero,valeur:v.valeur})});
    if(r){chargerReglages();if((r.attentions||[]).length)informer("Enregistré, mais attention",r.attentions.join(" "));}},
  retablirReglage:async d=>{const r=await poserQuestion({titre:"Rétablir la valeur conseillée ?",texte:d.titre+" : "+(d.conseil||"aucune"),bouton:"Rétablir",envoi:()=>agir("/api/politique/reglage",{numero:+d.numero,retablir:true})});if(r)chargerReglages();},
  nouveauCompte:async()=>{const r=await poserQuestion({titre:"Ajouter une personne",texte:"Elle choisira elle-même son mot de passe : vous ne le connaîtrez pas.",champs:[{nom:"nom",libelle:"Nom d'utilisateur",requis:true,max:32},{nom:"role",libelle:"Rôle",choix:ROLES}],bouton:"Créer",envoi:v=>agir("/api/comptes/creer",v)});
    if(r){chargerComptes();informer(r.message,CONSIGNE_CODE.trim(),r.code);}},
  reinitCompte:async d=>{const r=await poserQuestion({titre:"Nouveau code pour « "+d.nom+" » ?",texte:"Son mot de passe actuel cessera de marcher. Assurez-vous que la demande vient bien de cette personne : rappelez-la.",bouton:"Donner un code",envoi:()=>agir("/api/comptes/reinitialiser",{nom:d.nom})});
    if(r){chargerComptes();informer(r.message,CONSIGNE_CODE.trim(),r.code);}},
  roleCompte:async d=>{const r=await poserQuestion({titre:"Rôle de « "+d.nom+" »",champs:[{nom:"role",libelle:"Rôle",choix:ROLES,valeur:d.role}],bouton:"Enregistrer",envoi:v=>agir("/api/comptes/role",{nom:d.nom,role:v.role})});if(r)chargerComptes();},
  supprimerCompte:async d=>{const r=await poserQuestion({titre:"Supprimer « "+d.nom+" » ?",texte:"La personne sera déconnectée tout de suite. Ses actions passées restent dans le journal.",bouton:"Supprimer",danger:true,envoi:()=>agir("/api/comptes/supprimer",{nom:d.nom})});if(r)chargerComptes();},
};
function rafraichirDecisions(){chargerStats();if(document.querySelector(".tab.active").dataset.s==="alertes")chargerAlertes();else chargerPolitique();}
