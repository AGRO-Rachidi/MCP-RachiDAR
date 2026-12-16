"""MCP-RachiDAR : noms d'outils qui imitent un autre nom (pentest H11, H12 et L15).

Pourquoi : « lirе_capteur » avec un « е » cyrillique s'affiche exactement comme
« lire_capteur ». La politique les distingue (elle compare octet par octet), mais pas
l'œil : l'analyste croit à un faux positif et ajoute le nom piégé à la liste autorisée.
Ici on ne bloque rien : on DIT ce que l'œil ne voit pas.

Limite : la table des lettres jumelles est volontairement courte (cyrillique et grec, les
plus courantes). La liste complète d'Unicode (confusables.txt, UTS 39) a des milliers de
lignes ; tout mélange d'alphabets est signalé de toute façon, jumeau connu ou non.
"""

import re
import unicodedata

# Lettre étrangère -> lettre latine qu'elle imite (minuscules : on compare en minuscules).
_JUMELLES = str.maketrans({
    "а": "a", "в": "b", "е": "e", "ё": "e", "һ": "h", "і": "i", "ї": "i", "ј": "j", "к": "k", "ӏ": "l",
    "м": "m", "н": "h", "о": "o", "р": "p", "с": "c", "ѕ": "s", "т": "t", "у": "y", "ѵ": "v", "ԝ": "w",
    "х": "x", "ԁ": "d", "ɡ": "g", "ı": "i",
    "α": "a", "ε": "e", "ι": "i", "κ": "k", "ν": "v", "ο": "o", "ρ": "p", "τ": "t", "υ": "u", "χ": "x",
    "0": "o", "1": "l",
})


def replier(nom):
    """Forme « vue de loin » d'un nom : ce que l'œil en retient. Deux noms différents de même
    forme se confondent à l'écran."""
    t = unicodedata.normalize("NFKC", str(nom)).casefold()
    t = "".join(c for c in t if unicodedata.category(c) not in ("Cf", "Cc", "Mn"))
    return re.sub(r"[\s_.\-]+", "_", t.translate(_JUMELLES)).strip("_")


def _alphabet(c):
    if not c.isalpha():
        return None
    nom = unicodedata.name(c, "INCONNU").split(" ")[0]
    return {"FULLWIDTH": "LATIN", "MODIFIER": None}.get(nom, nom)


def caracteres_inhabituels(nom):
    """Caractères qui surprennent dans ce nom : invisibles, ou d'un autre alphabet que le reste.
    Un nom entièrement en cyrillique ou en arabe n'est pas suspect : c'est le MÉLANGE qui l'est."""
    nom = str(nom)
    invisibles = [c for c in nom if unicodedata.category(c) in ("Cf", "Cc", "Co", "Cn", "Zl", "Zp")]
    alphabets = {a for a in map(_alphabet, nom) if a}
    etrangers = [c for c in nom if _alphabet(c) not in (None, "LATIN")] if "LATIN" in alphabets else []
    pleine_chasse = [c for c in nom if unicodedata.normalize("NFKC", c) != c and _alphabet(c) == "LATIN"]
    vus = list(dict.fromkeys(invisibles + etrangers + pleine_chasse))
    codes = [f"U+{ord(c):04X}" for c in vus]
    # Les sondes ont déjà rendu visibles les caractères invisibles : « <U+202E> ».
    codes += [m for m in re.findall(r"<(U\+[0-9A-F]{4,6})>", nom) if m not in codes]
    return codes


def ressemble_a(nom, connus):
    """Le nom connu que `nom` imite à l'œil, ou None (égal à un nom connu : None aussi)."""
    connus = sorted(str(c) for c in connus or ())
    if str(nom) in connus:
        return None
    forme = replier(nom)
    return next((c for c in connus if forme and replier(c) == forme), None)


def remarque(nom, imite=None):
    """Phrase à afficher à côté d'un nom d'outil, ou None s'il n'a rien de particulier."""
    codes = caracteres_inhabituels(nom)
    if imite:
        return (f"ATTENTION, l'outil « {nom} » se lit comme l'outil autorisé « {imite} », mais ce n'est "
                "PAS le même nom" + (f" (caractères : {', '.join(codes[:5])})" if codes else "")
                + " : ne l'ajoutez pas à la politique sans vérifier")
    if codes:
        return (f"le nom d'outil « {nom} » contient des caractères inhabituels ({', '.join(codes[:5])}) "
                "qui peuvent tromper l'œil")
    return None
