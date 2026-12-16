// =============================================================================
// MCP-RachiDAR, tableau de bord : script de la page (M10.2).
// Sorti de la page pour que la politique CSP interdise TOUT script en ligne.
// Aucun gestionnaire « onclick » : un seul écouteur lit les attributs
// data-action ; les valeurs venues des données (adresse, port) passent par des
// attributs data-* échappés, jamais par du code fabriqué en collant du texte
// (cause du XSS stockée T6 de l'auto-pentest).
// =============================================================================
"use strict";
const JETON_CSRF=document.querySelector('meta[name="csrf-token"]')?.content||"";
// Session expirée ou absente : retour à la page de connexion.
const _fetch=window.fetch.bind(window);
window.fetch=async(...a)=>{const r=await _fetch(...a);if(r.status===401){location.href="/connexion";}return r;};
// Toute action passe par ici : jeton CSRF obligatoire, même origine seulement.
async function envoyer(url,corps){
  return(await fetch(url,{method:"POST",credentials:"same-origin",
    headers:{"Content-Type":"application/json","X-CSRF-Token":JETON_CSRF},body:JSON.stringify(corps)})).json();
}
let filtreActif="",toutVoir=false,networkVis=null;
let alertesOk=false,grapheOk=false,soarOk=false,aproposOk=false;
document.querySelectorAll(".tab").forEach(t=>t.addEventListener("click",()=>{
  document.querySelectorAll(".tab").forEach(x=>{x.classList.remove("active");x.setAttribute("aria-selected","false");});
  document.querySelectorAll(".section").forEach(x=>x.classList.remove("active"));
  t.classList.add("active");t.setAttribute("aria-selected","true");
  const s=t.dataset.s;
  document.getElementById("section-"+s).classList.add("active");
  // gestion.js : accueil, politique, réglages, comptes (relus à chaque ouverture).
  if(chargeurs[s])chargeurs[s]();
  if(s==="inventaire")chargerInventaire();
  if(s==="alertes"&&!alertesOk)chargerAlertes();
  if(s==="graphe"&&!grapheOk)chargerGraphe();
  if(s==="soar"&&!soarOk)chargerSOAR();
  if(s==="apropos"&&!aproposOk)chargerAPropos();
}));
async function chargerStats(){
  try{
    const d=await(await fetch("/api/stats")).json();
    document.getElementById("s-critique").textContent=d.alertes_critiques??"\u2014";
    document.getElementById("s-haute").textContent=d.alertes_hautes??"\u2014";
    document.getElementById("s-serveurs").textContent=d.serveurs??"\u2014";
    const el=document.getElementById("neo4j-badge");
    el.textContent=d.neo4j_ok?"Neo4j \u2713":"Neo4j \u2717";
    el.className="neo4j-badge "+(d.neo4j_ok?"neo4j-ok":"neo4j-err");
  }catch(e){}
}
async function chargerVersion(){
  try{const d=await(await fetch("/api/version")).json();document.getElementById("version-badge").textContent="v"+d.version;}catch(e){}
}
// Échappement HTML : les noms d'outils, d'agents et les en-têtes Host
// viennent du TRAFIC observé, donc potentiellement d'un attaquant. Les
// insérer tels quels dans innerHTML permettrait d'exécuter du code dans le
// navigateur de l'analyste (XSS stocké). Toute donnée dynamique passe par esc().
function esc(v){return String(v??"").replace(/[&<>"']/g,c=>({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c]));}
function dureeLisible(s){if(s===null||s===undefined)return"&#8212;";if(s<60)return Math.round(s)+" s";if(s<3600)return Math.round(s/60)+" min";if(s<86400)return(s/3600).toFixed(1)+" h";return(s/86400).toFixed(1)+" j";}
function dateCourte(d){return d?esc(String(d).replace("T"," ").slice(0,19)):"&#8212;";}
async function chargerInventaire(){
  const tb=document.getElementById("inv-body");
  tb.innerHTML='<tr><td colspan="14" class="empty"><span class="spinner"></span> Chargement&#8230;</td></tr>';
  try{
    const d=await(await fetch("/api/inventaire")).json();
    if(d.erreur){tb.innerHTML='<tr><td colspan="14" class="empty">&#9888;&#65039; '+esc(d.erreur)+'</td></tr>';return;}
    if(!d.serveurs.length){tb.innerHTML='<tr><td colspan="14" class="empty">Aucun serveur d&#233;tect&#233;.</td></tr>';return;}
    const sc={actif:"var(--moyenne)",surveille:"var(--haute)",isole:"var(--critique)"};
    tb.innerHTML=d.serveurs.map(s=>{
      const authB=s.authentifie==null?'<span class="badge">Inconnu</span>':s.authentifie?'<span class="badge b-vert">&#10003; Oui</span>':'<span class="badge b-rouge">&#10007; Non</span>';
      const invB=s.inventorie?'<span class="badge b-vert">&#10003; Oui</span>':'<span class="badge b-orange">Pas encore</span>';
      const cveBadges=(s.cves||[]).map(c=>'<a href="https://nvd.nist.gov/vuln/detail/'+encodeURIComponent(c)+'" target="_blank" rel="noopener" style="text-decoration:none"><span class="badge b-rouge">'+esc(c.replace("CVE-",""))+'</span></a>').join(" ")||"\u2014";
      const outils=(s.outils||[]).map(o=>'<span class="badge b-violet">'+esc(o)+'</span>').join(" ")||"\u2014";
      const agents=(s.agents||[]).map(esc).join(", ")||"\u2014";
      const decB=s.declare===false?'<span class="badge b-rouge">Non</span>':(s.declare===true?'<span class="badge b-vert">Oui</span>':"&#8212;");
      const c=sc[s.statut]||"var(--text-dim)";
      return'<tr><td><span class="server-id">'+esc(s.ip)+':'+esc(s.port)+'</span></td><td style="font-family:monospace;font-size:.8rem">'+esc(s.host_ip)+'</td><td>'+authB+'</td><td>'+invB+'</td><td>'+decB+'</td><td>'+cveBadges+'</td><td style="font-size:.78rem;color:var(--text-dim)">'+agents+'</td><td>'+outils+'</td><td style="font-size:.75rem">'+dateCourte(s.premiere_obs)+'</td><td style="font-size:.75rem">'+dateCourte(s.derniere_obs)+'</td><td>'+dureeLisible(s.duree_vie_s)+'</td><td><span class="badge b-grey">'+esc(s.nb_obs)+'</span></td><td><span class="badge b-grey">'+esc(s.nb_alertes)+'</span></td><td><span class="dot-status" style="background:'+c+'"></span>'+esc(s.statut)+'</td></tr>';
    }).join("");
  }catch(e){tb.innerHTML='<tr><td colspan="14" class="empty">Erreur : '+esc(e.message)+'</td></tr>';}
}
// « Que faire ? » : texte FIXE du dépôt (analyzer/que_faire.py), échappé quand même.
function blocAide(a){
  if(!a)return"";
  const signes=(a.signes||[]).length?'<p><strong>Signes qui doivent vous alerter :</strong></p><ul>'+a.signes.map(e=>"<li>"+esc(e)+"</li>").join("")+"</ul>":"";
  return'<details class="aide"><summary>Que faire ?</summary><p>'+esc(a.sens)+'</p><ol>'+a.etapes.map(e=>"<li>"+esc(e)+"</li>").join("")+'</ol><p><strong>Attention :</strong> '+esc(a.attention)+'</p>'+signes+'</details>';
}
async function chargerAlertes(filtre){
  if(filtre!==undefined)filtreActif=filtre;
  alertesOk=true;
  const c=document.getElementById("alertes-body");
  c.innerHTML='<div class="empty"><span class="spinner"></span> Chargement&#8230;</div>';
  try{
    // M9.7 : on affiche les CONSTATS (un par serveur et problème) et les
    // ALERTES CLIENT ; les événements bruts restent sur /api/alertes.
    const url="/api/constats?severite="+encodeURIComponent(filtreActif)+(toutVoir?"&tout=1":"");
    const d=await(await fetch(url)).json();
    document.getElementById("nb-acceptes").textContent=d.acceptes?"("+d.acceptes+")":"";
    document.getElementById("alertes-avis").innerHTML=avisConstats(d);
    if(!d.constats.length){c.innerHTML='<div class="empty">'+(d.evenements_bruts?"Rien dans cette cat\u00e9gorie.":"Rien \u00e0 montrer pour l'instant. Pour commencer : Accueil, puis \u00ab Analyser une capture \u00bb.")+'</div>';return;}
    const col={CRITIQUE:"var(--critique)",HAUTE:"var(--haute)",MOYENNE:"var(--moyenne)",BASSE:"var(--text-dim)"};
    c.innerHTML=d.constats.map(k=>{
      const ts=dateCourte(k.derniere);
      const sev=esc(k.severite||"\u2014");
      const cl=col[sev]||"var(--text-dim)";
      // 9B.1 : une CVE n'est attribuée que si le produit et sa version sont
      // identifiés (un lien par CVE) ; sinon, simple exemple de la classe.
      const cveLink=k.cve?String(k.cve).split(", ").map(c=>'<a href="https://nvd.nist.gov/vuln/detail/'+encodeURIComponent(c)+'" target="_blank" rel="noopener" style="color:'+cl+';font-family:monospace;font-size:.78rem">'+esc(c)+' &#8599;</a>').join("<br>"):(k.exemple_de_la_classe?'<span style="font-size:.72rem;color:var(--text-dim)">exemple de la classe : '+esc(k.exemple_de_la_classe)+'</span>':"&#8212;");
      const nature=k.categorie==="alerte_client"?'<span class="badge b-orange">poste client</span>':'<span class="badge b-rouge">serveur</span>';
      const outils=(k.outils_appeles.length?" &middot; appel\u00e9s : "+esc(k.outils_appeles.join(", ")):"")+(k.outils_listes.length?" &middot; list\u00e9s : "+esc(String(k.outils_listes.length)):"");
      return'<div class="alerte-row"><div class="ts">'+ts+'</div><div>'+nature+' <strong style="color:var(--text)">'+esc(k.libelle)+'</strong><span style="font-size:.76rem;color:var(--text-dim);margin-left:7px">'+esc(k.cible)+' &middot; '+esc(String(k.nb_evenements))+' \u00e9v\u00e9nement(s) &middot; appelants : '+esc(k.appelants.join(", ")||"\u2014")+outils+'</span><br><span style="font-size:.76rem;color:var(--text-dim)">'+esc(k.justification.join(" ; "))+'</span>'+(k.aide&&k.aide.rappel?'<br><span class="rappel">'+esc(k.aide.rappel)+'</span>':"")+blocDecision(k)+blocAide(k.aide)+'</div><div>'+cveLink+'</div><div><span class="badge sev-'+(col[sev]?sev:"BASSE")+'">'+sev+'</span></div></div>';
    }).join("");
  }catch(e){c.innerHTML='<div class="empty">Erreur : '+esc(e.message)+'</div>';}
}
function filtrer(btn,f){document.querySelectorAll(".filtre-btn").forEach(b=>b.classList.remove("active"));btn.classList.add("active");chargerAlertes(f);}
async function chargerGraphe(){
  grapheOk=true;
  try{
    const d=await(await fetch("/api/graphe")).json();
    const pal={Host:{background:"#e91e8c",border:"#c2185b"},MCPServer_ok:{background:"#00bcd4",border:"#0097a7"},MCPServer_vuln:{background:"#f85149",border:"#c62828"},Tool:{background:"#7c4dff",border:"#512da8"},Agent:{background:"#c6c642",border:"#9e9d24"}};
    const vn=new vis.DataSet(d.nodes.map(n=>({id:n.id,label:String(n.label??""),title:esc(n.title),color:pal[n.group]||{background:"#555",border:"#333"},font:{color:"#fff",size:12},shape:n.group.startsWith("MCPServer")?"diamond":n.group==="Host"?"box":n.group==="Agent"?"ellipse":"dot",size:n.group.startsWith("MCPServer")?26:18})));
    const ve=new vis.DataSet(d.edges.map((e,i)=>({id:i,from:e.from,to:e.to,label:e.label,arrows:{to:{enabled:true,scaleFactor:.65}},font:{size:9,color:"#8b949e",align:"middle"},color:{color:"#444c56",highlight:"#58a6ff"},smooth:{type:"continuous"}})));
    const cont=document.getElementById("graphe");
    if(networkVis)networkVis.destroy();
    networkVis=new vis.Network(cont,{nodes:vn,edges:ve},{layout:{improvedLayout:true},physics:{enabled:true,stabilization:{iterations:120},forceAtlas2Based:{gravitationalConstant:-45,springLength:110}},interaction:{hover:true,tooltipDelay:80}});
  }catch(e){document.getElementById("graphe").innerHTML='<div class="empty" style="padding-top:80px">Erreur : '+esc(e.message)+'</div>';}
}
async function chargerSOAR(){
  soarOk=true;
  const g=document.getElementById("soar-grid");
  g.innerHTML='<div class="empty"><span class="spinner"></span> Chargement&#8230;</div>';
  try{
    const d=await(await fetch("/api/inventaire")).json();
    if(!d.serveurs?.length){g.innerHTML='<div class="empty">Aucun serveur dans l\'inventaire.</div>';return;}
    g.innerHTML=d.serveurs.map((s,i)=>{
      const iso=s.statut==="isole";
      return'<div class="soar-card'+(iso?" isole":"")+'" id="sc-'+i+'"><div class="soar-title">'+esc(s.ip)+':'+esc(s.port)+'</div><div class="soar-meta">Auth : <strong style="color:'+(s.authentifie==null?"var(--texte-doux)":s.authentifie?"var(--ok)":"var(--critique)")+'">'+(s.authentifie==null?"Inconnu":s.authentifie?"Oui":"Non")+'</strong> &nbsp;|&nbsp; Vu par l\'&#233;quipe : <strong>'+(s.inventorie?"Oui":"Non")+'</strong> &nbsp;|&nbsp; Statut : <strong>'+esc(s.statut)+'</strong><br>CVE : <span style="font-family:monospace;font-size:.76rem">'+(esc((s.cves||[]).join(", "))||"&#8212;")+'</span></div><div class="soar-actions"><button class="btn btn-auto" data-action="soarSurveiller" data-ip="'+esc(s.ip)+'" data-port="'+esc(s.port)+'" data-idx="'+i+'" '+(iso?"disabled":"")+'>&#128994; Surveiller (auto)</button><button class="btn btn-danger" data-action="demander" data-type="isoler" data-ip="'+esc(s.ip)+'" data-port="'+esc(s.port)+'" data-idx="'+i+'" '+(iso?"disabled":"")+'>&#128308; Isoler</button><button class="btn btn-info" data-action="demander" data-type="inventorier" data-ip="'+esc(s.ip)+'" data-port="'+esc(s.port)+'" data-idx="'+i+'" '+(s.inventorie?"disabled":"")+'>&#128309; Marquer comme vu</button></div><div class="soar-result" id="sr-'+i+'"></div></div>';
    }).join("");
  }catch(e){g.innerHTML='<div class="empty">Erreur : '+esc(e.message)+'</div>';}
}
async function soarSurveiller(ip,port,idx){
  const el=document.getElementById("sr-"+idx);
  el.style.display="block";el.className="soar-result";el.innerHTML='<span class="spinner"></span> En cours&#8230;';
  try{
    const d=await envoyer("/api/soar/surveiller",{ip,port});
    el.className="soar-result "+(d.succes?"ok":"err");el.textContent=d.message;
    if(d.succes){chargerStats();setTimeout(chargerSOAR,700);}
  }catch(e){el.className="soar-result err";el.textContent="Erreur : "+e.message;}
}
async function demander(type,ip,port,idx){
  const isoler=type==="isoler",el=document.getElementById("sr-"+idx);
  const d=await poserQuestion(isoler?{
    titre:"Isoler "+ip+":"+port+" ?",texte:"Le serveur sera arr\u00eat\u00e9 tout de suite : les personnes qui l'utilisent seront coup\u00e9es.",
    champs:[{nom:"motif",libelle:"Pourquoi ?",requis:true}],bouton:"Isoler",danger:true,
    envoi:v=>agir("/api/soar/isoler",{ip,port,motif:v.motif}),confirmation:true
  }:{
    titre:"Marquer "+ip+":"+port+" comme vu ?",texte:"Vos coll\u00e8gues sauront que quelqu'un s'en occupe. Cela n'autorise pas le serveur.",
    champs:[],bouton:"Marquer comme vu",envoi:()=>agir("/api/soar/inventorier",{ip,port})});
  if(!d)return;
  el.style.display="block";el.className="soar-result ok";el.textContent=d.message;
  chargerStats();setTimeout(chargerSOAR,900);
}
async function chargerAPropos(){
  aproposOk=true;
  try{
    const v=await(await fetch("/api/version")).json();
    document.getElementById("about-desc").textContent=v.description||"\u2014";
    document.getElementById("about-auteur").textContent=v.auteur||"\u2014";
    document.getElementById("about-institution").textContent=v.institution||"\u2014";
    document.getElementById("about-version").textContent=v.version||"\u2014";
    document.getElementById("about-date").textContent=v.date_build||"\u2014";
    const dep=document.getElementById("about-depot");dep.href=v.depot||"#";dep.textContent="\u2192 "+(v.depot||"D\u00e9p\u00f4t GitHub");
  }catch(e){}
  const cvess=["CVE-2025-49596","CVE-2025-66414","CVE-2026-49257"];
  const tbody=document.getElementById("cve-tbody");
  const rows=await Promise.all(cvess.map(async id=>{
    try{
      const d=await(await fetch("/api/cve/"+id)).json();
      const cl=d.cvss>=10?"cvss-10":d.cvss>=9?"cvss-9":"cvss-8";
      return'<tr><td style="font-family:monospace;font-weight:700">'+esc(d.cve_id)+'</td><td><span class="badge b-rouge">'+esc(d.classe)+'</span></td><td style="font-size:.8rem;color:var(--text-dim)">'+esc(d.titre)+'</td><td class="'+cl+'">'+esc(d.cvss)+'</td><td><a href="'+esc(d.nvd_url)+'" target="_blank">NVD &#8599;</a></td></tr>';
    }catch(e){return'<tr><td colspan="5" style="color:var(--text-dim)">'+id+'</td></tr>';}
  }));
  tbody.innerHTML=rows.join("");
  chargerHealth();
}
async function chargerHealth(){
  const g=document.getElementById("health-grid");
  g.innerHTML='<div class="health-item"><span class="spinner"></span> V\u00e9rification\u2026</div>';
  try{
    const d=await(await fetch("/api/health")).json();
    const items=[{label:"Neo4j",ok:d.neo4j,desc:"Base de l'inventaire et du graphe (facultative)"},{label:"Logs alertes",ok:d.log_alertes,desc:"Fichier mcp-rachidar.log"},{label:"Docker",ok:d.docker,desc:"Action \u00ab isoler \u00bb seulement (facultative)"}];
    g.innerHTML=items.map(i=>'<div class="health-item '+(i.ok?"health-ok":"health-err")+'"><span style="font-size:1.1rem">'+(i.ok?"\u2705":"\u274c")+'</span><div><div style="font-weight:600;font-size:.82rem">'+i.label+'</div><div style="font-size:.74rem;color:var(--text-dim)">'+i.desc+'</div></div></div>').join("");
  }catch(e){g.innerHTML='<div class="health-item health-err">&#10060; Impossible de v&#233;rifier</div>';}
}
chargerStats();chargerVersion();chargeurs.accueil();chargerOrigine();
setInterval(()=>{chargerStats();const a=document.querySelector(".tab.active")?.dataset.s;if(a==="inventaire")chargerInventaire();if(a==="alertes"&&!document.querySelector("details.aide[open],.modal-overlay.visible"))chargerAlertes();if(a==="soar")chargerSOAR();},60000);
// Écouteur UNIQUE des actions (remplace les gestionnaires en ligne).
document.addEventListener("click",e=>{
  const el=e.target.closest("[data-action]");if(!el||el.disabled)return;
  const d=el.dataset;
  if(actionsGestion[d.action]){actionsGestion[d.action](d,el);return;}
  switch(d.action){
    case "chargerInventaire":chargerInventaire();break;
    case "chargerAlertes":chargerAlertes();break;
    case "chargerGraphe":chargerGraphe();break;
    case "chargerSOAR":chargerSOAR();break;
    case "chargerHealth":chargerHealth();break;
    case "filtrer":toutVoir=false;filtrer(el,d.arg||"");break;
    case "toutVoir":toutVoir=true;chargerAlertes();break;
    case "soarSurveiller":soarSurveiller(d.ip,d.port,d.idx);break;
    case "demander":demander(d.type,d.ip,d.port,d.idx);break;
    case "ouvrirApparence":ouvrirApparence();break;
    case "fermerApparence":fermerApparence();break;
    case "choisirAccent":changerApparence({accent:d.couleur||""});break;
  }
});
// --- Apparence (thème, couleur, taille du texte), réglée par chaque utilisateur. ---
// theme.js vérifie chaque valeur ; ici on ne fait que relayer les choix de la fenêtre.
const fenApp=document.getElementById("fenetre-apparence");
let dernierFocus=null;
function majFenetreApparence(){
  const c=window.RachidarApparence.lire();
  fenApp.querySelectorAll('input[name="theme"]').forEach(i=>{i.checked=i.value===c.theme;});
  fenApp.querySelectorAll('input[name="taille"]').forEach(i=>{i.checked=i.value===c.taille;});
  fenApp.querySelectorAll(".pastille-couleur").forEach(b=>b.setAttribute("aria-pressed",String((b.dataset.couleur||"").toLowerCase()===c.accent.toLowerCase())));
  if(c.accent)document.getElementById("accent-libre").value=c.accent;
}
function changerApparence(modif){
  window.RachidarApparence.enregistrer(Object.assign(window.RachidarApparence.lire(),modif));
  majFenetreApparence();
}
function ouvrirApparence(){
  dernierFocus=document.activeElement;majFenetreApparence();fenApp.classList.add("visible");
  (fenApp.querySelector('input[name="theme"]:checked')||fenApp.querySelector("input")).focus();
}
function fermerApparence(){fenApp.classList.remove("visible");if(dernierFocus)dernierFocus.focus();}
fenApp.addEventListener("change",e=>{
  const i=e.target;
  if(i.name==="theme")changerApparence({theme:i.value});
  else if(i.name==="taille")changerApparence({taille:i.value});
  else if(i.id==="accent-libre")changerApparence({accent:i.value});
});
// Échap ferme la fenêtre ; un clic sur le voile aussi (accessibilité au clavier).
document.addEventListener("keydown",e=>{if(e.key==="Escape"&&fenApp.classList.contains("visible"))fermerApparence();});
fenApp.addEventListener("click",e=>{if(e.target===fenApp)fermerApparence();});

