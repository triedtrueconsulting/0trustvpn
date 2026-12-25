#!/usr/bin/env python3
"""
Generate the translated landing pages: web/es.html, web/de.html, web/fr.html.

One page per language, served at /es, /de and /fr, and deliberately only
one. The English site is fifteen pages, and three of them (checkout, trial,
renewal) are applications wired to shared scripts and gates; the legal pages
are binding text, and a translated contract is a second binding text that
needs the same lawyer as the first. So each language gets the page that
search engines and answer engines actually rank — what this is, how it
routes, what it keeps, what it costs, and the questions people ask — and
says plainly that the trial, checkout and legal pages are in English and
that the English policy and terms are the ones that bind.

Generated rather than hand-written three times, for the same reasons as
gen-seo.py and gen-sitemap.py: the prices come from api/main.py's PRICING
and the trial fallback from its default, so a price change cannot leave
three translations quoting the old figure; and the structure, nav and
hreflang links are one template, so the three cannot drift apart. The
string tables below are the only per-language part.

The copy follows the English site's rules, not looser ones: no trial length
is asserted (the number is a server-rendered fallback that /trial-config.js
replaces from /api/v1/config), no device cap is asserted the same way, and
no coin is named beyond Bitcoin, which is what a fresh install can take.
The translations were written for this project and have not been reviewed
by a native speaker; that review is worth doing before relying on them.

    ./scripts/gen-i18n.py            # rewrite the pages
    ./scripts/gen-i18n.py --check    # exit 1 if any is out of date

Run gen-seo.py after this: it owns the JSON-LD and og/twitter copies.
"""
import html, os, re, sys

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
WEB = os.path.join(REPO, "web")
SITE = "https://0trustvpn.com"

# (code, path, page file, og:locale, name of the language in itself)
LANGS = [
    ("en", "/",   "index.html", "en",    "English"),
    ("es", "/es", "es.html",    "es_ES", "Español"),
    ("de", "/de", "de.html",    "de_DE", "Deutsch"),
    ("fr", "/fr", "fr.html",    "fr_FR", "Français"),
]

BEGIN, END = "<!-- I18N:ALTERNATES -->", "<!-- /I18N:ALTERNATES -->"


def api_constants():
    src = open(os.path.join(REPO, "api", "main.py")).read()
    block = re.search(r"^PRICING\s*=\s*\{(.*?)\}", src, re.S | re.M).group(1)
    pricing = {int(m): float(p) for m, p in
               re.findall(r"(\d+)\s*:\s*([\d.]+)", block)}
    def env_default(name):
        return int(re.search(
            name + r'\s*=\s*int\(os\.environ\.get\(\s*"[^"]+"\s*,\s*"(\d+)"',
            src).group(1))
    days = env_default("TRIAL_DAYS_DEFAULT")
    trial_devs = env_default("TRIAL_MAX_DEVICES_DEFAULT")
    paid_devs = env_default("MAX_DEVICES_PER_ACCOUNT")
    return pricing, days, trial_devs, paid_devs


# ---------------------------------------------------------------------------
# String tables. HTML is allowed in values; {days}, {tdevs} and {pdevs} become
# live spans that /trial-config.js fills from /api/v1/config.
# ---------------------------------------------------------------------------
T = {}

T["es"] = dict(
    title="VPN anónima sin registros — WireGuard multisalto",
    desc="VPN WireGuard sin registros que no pregunta quién eres: sin email ni "
         "contraseña, pago en Bitcoin. Multisalto por Suiza, Islandia y Rumanía.",
    crumb="/ español",
    nav=["Cómo funciona", "Jurisdicciones", "Precios", "Auditoría", "Descargas",
         "Estado", "Ayuda", "Proxy gratis", "Prueba gratis"],
    skip="Saltar al contenido",
    h1="Una VPN que no sabe tu nombre",
    sub="Una VPN WireGuard sin registros. Tu cuenta es un código de 16 "
        "caracteres: sin email, sin contraseña, sin nombre. Se paga en "
        "Bitcoin, directamente al operador, sin intermediarios.",
    short="<strong>Lo esencial:</strong> pruébala gratis durante {days} días, "
          "sin tarjeta y sin email. Después, desde {from} al mes.",
    cta="Empezar gratis, sin tarjeta &rarr;",
    english_note="La prueba, el pago y las páginas legales están en inglés. "
                 "Las versiones en inglés de la <a href=\"/privacy\">política de "
                 "privacidad</a> y de los <a href=\"/terms\">términos</a> son las "
                 "que tienen validez.",
    h_what="Qué es",
    what=[
        "0trustvpn cifra tu tráfico con WireGuard y lo saca a internet desde "
        "uno de nuestros servidores, de modo que las webs ven la dirección del "
        "servidor y no la tuya, y tu proveedor de internet ve solo un túnel "
        "cifrado.",
        "No hay cuenta en el sentido habitual. Al registrarte recibes un "
        "código aleatorio, y ese código es la cuenta entera: no lo asociamos "
        "a ningún email, nombre ni método de pago, porque no te pedimos "
        "ninguno.",
    ],
    h_how="Cómo enruta tu tráfico",
    how=[
        "<strong>Un salto:</strong> entras y sales por el mismo servidor. Es "
        "lo más rápido.",
        "<strong>Multisalto:</strong> entras por un país y sales por otro. El "
        "servidor de entrada ve tu dirección pero no adónde vas; el de salida "
        "ve adónde vas pero no quién eres.",
        "Tres servidores, en <strong>Zúrich</strong> (Suiza), "
        "<strong>Reikiavik</strong> (Islandia) y <strong>Bucarest</strong> "
        "(Rumanía), todos fuera de las alianzas de inteligencia de los Cinco, "
        "Nueve y Catorce Ojos.",
        "Los servidores funcionan solo en memoria RAM: al reiniciarse no "
        "conservan nada.",
    ],
    h_keep="Lo que no guardamos",
    keep=[
        "Registros de conexión: ni cuándo te conectas ni desde dónde.",
        "Registros de tráfico: ni qué webs visitas ni qué descargas.",
        "Registros de DNS: las consultas se resuelven con el registro "
        "desactivado y salen del servidor cifradas (DNS sobre TLS).",
        "Datos personales: no los pedimos, así que no los tenemos.",
    ],
    keep_proof="No hace falta creernos: la <a href=\"/audit\">auditoría</a> "
               "(en inglés) documenta qué se guarda y qué no, e incluye un "
               "script que cualquiera puede ejecutar contra un servidor real.",
    h_price="Precios",
    months={1: "1 mes", 3: "3 meses", 12: "12 meses"},
    price_fmt="{p}&nbsp;US$",
    price_note="Pago en Bitcoin, sin suscripción: nada se renueva solo. "
               "Hasta {pdevs} dispositivos por cuenta ({tdevs} durante la prueba).",
    h_faq="Preguntas frecuentes",
    faq=[
        ("¿Es una VPN gratuita?",
         "No. Es un servicio de pago con una prueba gratuita de verdad: "
         "{days} días, sin tarjeta, sin email y sin formulario. Recibes el "
         "mismo tipo de código anónimo que un cliente de pago."),
        ("¿Guardáis registros?",
         "No guardamos registros de conexión, de tráfico ni de DNS. La "
         "auditoría publicada explica exactamente qué se almacena (por "
         "ejemplo, la fecha de caducidad de tu cuenta) y cómo comprobarlo."),
        ("¿Quién está detrás del servicio?",
         "La empresa operadora es 0trust GmbH, con sede en Suiza. Los "
         "servidores están en tres países distintos, y la jurisdicción de la "
         "empresa y la de los servidores son cuestiones diferentes."),
        ("¿Pagar con Bitcoin es anónimo?",
         "Es seudónimo, no anónimo. Generamos una dirección nueva para cada "
         "factura, pero la cadena de Bitcoin es pública: si tus monedas "
         "vienen de un exchange con tu nombre, ese vínculo existe antes de "
         "llegar a nosotros."),
        ("¿En qué dispositivos funciona?",
         "Windows, macOS, Linux y Android. En iPhone y iPad funciona con la "
         "app oficial de WireGuard, importando la configuración con un "
         "código QR."),
        ("¿Puedo pedir un reembolso?",
         "Sí, dentro de los 30 días. Escríbenos con el número de factura y "
         "una dirección, y te devolvemos el importe a mano; reembolsar un mes "
         "descuenta ese mes de la cuenta."),
    ],
    end_cta="Pruébala antes de pagar a nadie.",
    end_sub="{days} días gratis, sin tarjeta ni email.",
    other_langs="Otros idiomas",
)

T["de"] = dict(
    title="Anonymes VPN ohne Logs — WireGuard Multi-Hop",
    desc="Ein WireGuard-VPN ohne Logs, das nicht fragt, wer du bist: keine "
         "E-Mail, kein Passwort, Zahlung in Bitcoin. Multi-Hop über drei Länder.",
    crumb="/ deutsch",
    nav=["So funktioniert's", "Standorte", "Preise", "Audit", "Download",
         "Status", "Hilfe", "Gratis-Proxy", "Gratis testen"],
    skip="Zum Inhalt springen",
    h1="Ein VPN, das deinen Namen nicht kennt",
    sub="Ein WireGuard-VPN ohne Logs. Dein Konto ist ein 16-stelliger Code: "
        "keine E-Mail, kein Passwort, kein Name. Bezahlt wird in Bitcoin, "
        "direkt an den Betreiber, ohne Zahlungsdienstleister dazwischen.",
    short="<strong>Kurz gesagt:</strong> {days} Tage kostenlos testen, ohne "
          "Kreditkarte und ohne E-Mail. Danach ab {from} im Monat.",
    cta="Kostenlos starten, ohne Karte &rarr;",
    english_note="Testzugang, Bezahlung und die rechtlichen Seiten sind auf "
                 "Englisch. Verbindlich sind die englischen Fassungen der "
                 "<a href=\"/privacy\">Datenschutzerklärung</a> und der "
                 "<a href=\"/terms\">Nutzungsbedingungen</a>.",
    h_what="Was es ist",
    what=[
        "0trustvpn verschlüsselt deinen Datenverkehr mit WireGuard und leitet "
        "ihn über einen unserer Server ins Internet. Websites sehen die "
        "Adresse des Servers statt deiner, und dein Internetanbieter sieht "
        "nur einen verschlüsselten Tunnel.",
        "Ein Konto im üblichen Sinn gibt es nicht. Bei der Anmeldung erhältst "
        "du einen zufälligen Code, und dieser Code ist das ganze Konto: Wir "
        "verknüpfen ihn mit keiner E-Mail-Adresse, keinem Namen und keiner "
        "Zahlungsmethode, weil wir nach nichts davon fragen.",
    ],
    h_how="Wie dein Datenverkehr läuft",
    how=[
        "<strong>Single-Hop:</strong> Ein- und Ausgang über denselben Server. "
        "Am schnellsten.",
        "<strong>Multi-Hop:</strong> Du gehst in einem Land hinein und in "
        "einem anderen hinaus. Der Eingangsserver sieht deine Adresse, aber "
        "nicht dein Ziel; der Ausgangsserver sieht das Ziel, aber nicht, wer "
        "du bist.",
        "Drei Server, in <strong>Zürich</strong> (Schweiz), "
        "<strong>Reykjavík</strong> (Island) und <strong>Bukarest</strong> "
        "(Rumänien), alle außerhalb der Geheimdienstallianzen Five, Nine und "
        "Fourteen Eyes.",
        "Die Server laufen nur im Arbeitsspeicher: Nach einem Neustart ist "
        "nichts mehr da.",
    ],
    h_keep="Was wir nicht speichern",
    keep=[
        "Verbindungsprotokolle: weder wann noch von wo du dich verbindest.",
        "Verkehrsprotokolle: weder welche Seiten du besuchst noch was du "
        "herunterlädst.",
        "DNS-Protokolle: Anfragen werden ohne Protokollierung aufgelöst und "
        "verlassen den Server verschlüsselt (DNS over TLS).",
        "Persönliche Daten: Wir fragen nicht danach, also haben wir keine.",
    ],
    keep_proof="Du musst uns nicht glauben: Das <a href=\"/audit\">Audit</a> "
               "(auf Englisch) dokumentiert, was gespeichert wird und was "
               "nicht, mit einem Skript, das jeder gegen einen echten Server "
               "laufen lassen kann.",
    h_price="Preise",
    months={1: "1 Monat", 3: "3 Monate", 12: "12 Monate"},
    price_fmt="{p}&nbsp;US$",
    price_note="Zahlung in Bitcoin, kein Abo: Nichts verlängert sich von "
               "selbst. Bis zu {pdevs} Geräte pro Konto ({tdevs} im Test).",
    h_faq="Häufige Fragen",
    faq=[
        ("Ist das ein kostenloses VPN?",
         "Nein. Es ist ein kostenpflichtiger Dienst mit einem echten "
         "kostenlosen Test: {days} Tage, ohne Kreditkarte, ohne E-Mail, ohne "
         "Formular. Du bekommst dieselbe Art anonymen Code wie zahlende "
         "Kunden."),
        ("Speichert ihr Logs?",
         "Wir speichern keine Verbindungs-, Verkehrs- oder DNS-Protokolle. "
         "Das veröffentlichte Audit erklärt genau, was gespeichert wird (etwa "
         "das Ablaufdatum deines Kontos) und wie man das überprüft."),
        ("Wer betreibt den Dienst?",
         "Betreiber ist die 0trust GmbH mit Sitz in der Schweiz. Die Server "
         "stehen in drei verschiedenen Ländern; der Sitz des Unternehmens und "
         "der Standort der Server sind zwei verschiedene Fragen."),
        ("Ist die Zahlung mit Bitcoin anonym?",
         "Sie ist pseudonym, nicht anonym. Wir erzeugen für jede Rechnung eine "
         "neue Adresse, aber die Bitcoin-Blockchain ist öffentlich: Stammen "
         "deine Coins von einer Börse, die deinen Namen kennt, besteht diese "
         "Verbindung schon, bevor sie bei uns ankommen."),
        ("Auf welchen Geräten funktioniert es?",
         "Windows, macOS, Linux und Android. Auf iPhone und iPad über die "
         "offizielle WireGuard-App, indem du die Konfiguration per QR-Code "
         "importierst."),
        ("Kann ich mein Geld zurückbekommen?",
         "Ja, innerhalb von 30 Tagen. Schreib uns die Rechnungsnummer und "
         "eine Adresse, dann überweisen wir den Betrag von Hand zurück; ein "
         "erstatteter Monat wird vom Konto abgezogen."),
    ],
    end_cta="Teste es, bevor du jemandem Geld schickst.",
    end_sub="{days} Tage kostenlos, ohne Karte und ohne E-Mail.",
    other_langs="Andere Sprachen",
)

T["fr"] = dict(
    title="VPN anonyme sans logs — WireGuard multi-saut",
    desc="Un VPN WireGuard sans logs qui ne demande pas qui vous êtes : ni "
         "email ni mot de passe, paiement en Bitcoin. Multi-saut sur trois pays.",
    crumb="/ français",
    nav=["Fonctionnement", "Juridictions", "Tarifs", "Audit", "Téléchargement",
         "État", "Aide", "Proxy gratuit", "Essai gratuit"],
    skip="Aller au contenu",
    h1="Un VPN qui ne connaît pas votre nom",
    sub="Un VPN WireGuard sans logs. Votre compte est un code de 16 "
        "caractères : pas d’email, pas de mot de passe, pas de nom. Le "
        "paiement se fait en Bitcoin, directement à l’opérateur, sans "
        "intermédiaire.",
    short="<strong>L’essentiel :</strong> essayez gratuitement pendant {days} "
          "jours, sans carte et sans email. Ensuite, à partir de {from} "
          "par mois.",
    cta="Commencer gratuitement, sans carte &rarr;",
    english_note="L’essai, le paiement et les pages juridiques sont en anglais. "
                 "Ce sont les versions anglaises de la <a href=\"/privacy\">"
                 "politique de confidentialité</a> et des <a href=\"/terms\">"
                 "conditions d’utilisation</a> qui font foi.",
    h_what="De quoi s’agit-il",
    what=[
        "0trustvpn chiffre votre trafic avec WireGuard et le fait sortir sur "
        "internet depuis l’un de nos serveurs : les sites voient l’adresse du "
        "serveur et non la vôtre, et votre fournisseur d’accès ne voit qu’un "
        "tunnel chiffré.",
        "Il n’y a pas de compte au sens habituel. À l’inscription, vous "
        "recevez un code aléatoire, et ce code est tout le compte : nous ne "
        "l’associons à aucun email, nom ou moyen de paiement, puisque nous ne "
        "vous en demandons aucun.",
    ],
    h_how="Comment votre trafic circule",
    how=[
        "<strong>Simple saut :</strong> vous entrez et sortez par le même "
        "serveur. C’est le plus rapide.",
        "<strong>Multi-saut :</strong> vous entrez par un pays et sortez par "
        "un autre. Le serveur d’entrée voit votre adresse mais pas votre "
        "destination ; le serveur de sortie voit la destination mais pas qui "
        "vous êtes.",
        "Trois serveurs, à <strong>Zurich</strong> (Suisse), "
        "<strong>Reykjavik</strong> (Islande) et <strong>Bucarest</strong> "
        "(Roumanie), tous en dehors des alliances de renseignement Five, Nine "
        "et Fourteen Eyes.",
        "Les serveurs tournent uniquement en mémoire vive : après un "
        "redémarrage, il ne reste rien.",
    ],
    h_keep="Ce que nous ne conservons pas",
    keep=[
        "Journaux de connexion : ni quand ni d’où vous vous connectez.",
        "Journaux de trafic : ni les sites que vous visitez ni ce que vous "
        "téléchargez.",
        "Journaux DNS : les requêtes sont résolues sans journalisation et "
        "quittent le serveur chiffrées (DNS sur TLS).",
        "Données personnelles : nous ne les demandons pas, donc nous ne les "
        "avons pas.",
    ],
    keep_proof="Inutile de nous croire sur parole : l’<a href=\"/audit\">audit</a> "
               "(en anglais) documente ce qui est conservé et ce qui ne l’est "
               "pas, avec un script que chacun peut lancer contre un vrai "
               "serveur.",
    h_price="Tarifs",
    months={1: "1 mois", 3: "3 mois", 12: "12 mois"},
    price_fmt="{p}&nbsp;$&nbsp;US",
    price_note="Paiement en Bitcoin, sans abonnement : rien ne se renouvelle "
               "tout seul. Jusqu’à {pdevs} appareils par compte ({tdevs} pendant "
               "l’essai).",
    h_faq="Questions fréquentes",
    faq=[
        ("Est-ce un VPN gratuit ?",
         "Non. C’est un service payant avec un véritable essai gratuit : "
         "{days} jours, sans carte, sans email et sans formulaire. Vous "
         "recevez le même type de code anonyme qu’un client payant."),
        ("Conservez-vous des logs ?",
         "Nous ne conservons ni journaux de connexion, ni journaux de trafic, "
         "ni journaux DNS. L’audit publié explique précisément ce qui est "
         "stocké (par exemple la date d’expiration de votre compte) et comment "
         "le vérifier."),
        ("Qui exploite le service ?",
         "La société exploitante est 0trust GmbH, établie en Suisse. Les "
         "serveurs se trouvent dans trois pays différents ; la juridiction de "
         "la société et celle des serveurs sont deux questions distinctes."),
        ("Payer en Bitcoin, est-ce anonyme ?",
         "C’est pseudonyme, pas anonyme. Nous générons une nouvelle adresse "
         "pour chaque facture, mais la blockchain Bitcoin est publique : si "
         "vos bitcoins viennent d’une plateforme d’échange qui connaît votre "
         "nom, ce lien existe avant même qu’ils nous parviennent."),
        ("Sur quels appareils fonctionne-t-il ?",
         "Windows, macOS, Linux et Android. Sur iPhone et iPad, via "
         "l’application officielle WireGuard, en important la configuration "
         "par QR code."),
        ("Puis-je être remboursé ?",
         "Oui, sous 30 jours. Envoyez-nous le numéro de facture et une "
         "adresse, et nous renvoyons le montant à la main ; un mois remboursé "
         "est retiré du compte."),
    ],
    end_cta="Essayez avant d’envoyer de l’argent à qui que ce soit.",
    end_sub="{days} jours gratuits, sans carte ni email.",
    other_langs="Autres langues",
)

NAV_HREFS = ["/#how", "/#jurisdictions", "/#pricing", "/audit", "/download",
             "/status", "/help", "/proxy"]


def alternates(indent=""):
    """hreflang links, identical on every page in the set — each page lists
    itself as well as the others, which is what the spec asks for."""
    lines = [BEGIN]
    for code, path, _fn, _loc, _name in LANGS:
        lines.append(f'<link rel="alternate" hreflang="{code}" href="{SITE}{path}">')
    lines.append(f'<link rel="alternate" hreflang="x-default" href="{SITE}/">')
    lines.append(END)
    return "\n".join(indent + l for l in lines)


def live(s, days, tdevs, pdevs):
    return (s.replace("{days}", f'<span data-trial="days">{days}</span>')
             .replace("{tdevs}", f'<span data-trial="devs">{tdevs}</span>')
             .replace("{pdevs}", f'<span data-paid="devs">{pdevs}</span>'))


def lang_links(current):
    out = []
    for code, path, _fn, _loc, name in LANGS:
        if code == current:
            out.append(f'<span aria-current="true">{name}</span>')
        else:
            out.append(f'<a href="{path}" hreflang="{code}" lang="{code}">{name}</a>')
    return " &middot; ".join(out)


STYLE = """<style>
  :root{--bg:#0c0c0a;--ink:#f4ede0;--amber:#d4a574;--terra:#c44536;--moss:#7d8f5a;--line:#2a2820}
  *{box-sizing:border-box}
  body{margin:0;background:var(--bg);color:var(--ink);
    font:16px/1.65 "IBM Plex Sans",ui-sans-serif,system-ui,sans-serif}
  main{max-width:40rem;margin:0 auto;padding:4rem 1.25rem 6rem}
  h1{font:400 2.4rem/1.15 "Instrument Serif",Georgia,serif;margin:0 0 .5rem}
  h2{font:400 1.6rem/1.2 "Instrument Serif",Georgia,serif;margin:2.75rem 0 .75rem}
  h3{font:600 1rem/1.4 inherit;margin:0 0 .4rem}
  .sub{color:#a89f8d;margin:0 0 2.5rem}
  .ok{border-left:3px solid var(--moss);padding:.6rem 0 .6rem 1rem;margin:1.5rem 0}
  .note{border-left:3px solid var(--line);padding:.6rem 0 .6rem 1rem;margin:1.5rem 0;
    color:#a89f8d;font-size:.94rem}
  ul{padding-left:1.1rem}
  li{margin:.35rem 0}
  .muted{color:#8a8172;font-size:.92rem}
  a{color:var(--amber)}
  .q{border-top:1px solid var(--line);padding:1.1rem 0}
  .q p{margin:0;color:#a89f8d}
  .cta{display:inline-block;background:var(--amber);color:#0c0c0a;
    font-weight:600;padding:.8rem 1.3rem;border-radius:6px;text-decoration:none}
  .cta:hover{background:#e0b689}
  .prices{display:grid;grid-template-columns:repeat(auto-fit,minmax(9rem,1fr));gap:.8rem;
    margin:1rem 0}
  .price{border:1px solid var(--line);border-radius:10px;padding:1rem 1.1rem;
    background:#111008;
    background-image:linear-gradient(180deg,rgba(244,237,224,0.035) 0%,transparent 40%);
    box-shadow:0 4px 16px rgba(0,0,0,0.4),0 1px 2px rgba(0,0,0,0.55)}
  .price .t{display:block;font:500 .72rem/1.3 "JetBrains Mono",ui-monospace,monospace;
    text-transform:uppercase;letter-spacing:.08em;color:#6f6858;margin:0 0 .4rem}
  .price .v{font:700 1.5rem/1.1 "JetBrains Mono",ui-monospace,monospace}
  .langs{margin-top:2.5rem}
  .langs [aria-current]{color:var(--ink)}

/* Keyboard focus. :focus-visible so a mouse click does not leave a ring
   behind, but anyone navigating by keyboard can always see where they are. */
a:focus-visible, button:focus-visible {
  outline: none; border-radius: 2px;
  box-shadow: 0 0 0 3px rgba(212,165,116,0.3);
}
</style>"""


def build(code, pricing, days, tdevs, pdevs):
    t = T[code]
    _c, path, _fn, locale, _n = next(l for l in LANGS if l[0] == code)
    monthly = t["price_fmt"].format(p=f"{pricing[1]:g}")
    L = lambda s: live(s, days, tdevs, pdevs).replace("{from}", monthly)
    e = lambda s: html.escape(s, quote=True)
    url = SITE + path
    nav_links = "\n".join(f'    <a href="{h}">{lbl}</a>'
                          for h, lbl in zip(NAV_HREFS, t["nav"][:8]))
    cards = "\n".join(
        f'    <div class="price" data-months="{m}" data-price="{p:g}">'
        f'<span class="t">{t["months"][m]}</span>'
        f'<span class="v">{t["price_fmt"].format(p=f"{p:g}")}</span></div>'
        for m, p in sorted(pricing.items()))
    faq = "\n".join(
        f'  <div class="q">\n    <h3>{q}</h3>\n    <p>{L(a)}</p>\n  </div>'
        for q, a in t["faq"])
    lis = lambda xs: "\n".join(f"    <li>{x}</li>" for x in xs)
    paras = "\n".join(f"  <p>{p}</p>" for p in t["what"])
    return f"""<!doctype html>
<!-- Generated by scripts/gen-i18n.py — edit the string table there, not this file. -->
<html lang="{code}">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{e(t["title"])}</title>
<meta name="description" content="{e(t["desc"])}">
<link rel="canonical" href="{url}">
<meta name="robots" content="index, follow, max-image-preview:large, max-snippet:-1, max-video-preview:-1">
{alternates()}

<meta property="og:type" content="website">
<meta property="og:site_name" content="0trustvpn">
<meta property="og:locale" content="{locale}">
<meta property="og:title" content="{e(t["title"])}">
<meta property="og:description" content="{e(t["desc"])}">
<meta property="og:url" content="{url}">
<meta property="og:image" content="https://0trustvpn.com/og.png">
<meta property="og:image:width" content="1200">
<meta property="og:image:height" content="630">
<meta property="og:image:alt" content="0trustvpn">
<meta name="twitter:card" content="summary_large_image">
<meta name="twitter:title" content="{e(t["title"])}">
<meta name="twitter:description" content="{e(t["desc"])}">
<meta name="twitter:image" content="https://0trustvpn.com/og.png">
<link rel="icon" href="/favicon.svg" type="image/svg+xml">
<link rel="icon" href="/favicon.ico" sizes="any">
<link rel="apple-touch-icon" href="/favicon.svg">
<link rel="stylesheet" href="/site.css">
{STYLE}
</head>
<body class="has-sitenav">

<nav class="sitenav">
  <a class="sitenav-skip" href="#content">{t["skip"]}</a>
  <a class="sitenav-brand" href="/"><span class="zero">0</span><span>trustvpn</span></a>
  <span class="sitenav-crumb">{t["crumb"]}</span>
  <div class="sitenav-links">
{nav_links}
  </div>
  <a class="sitenav-cta" href="/trial">{t["nav"][8]}</a>
</nav>
<main id="content" tabindex="-1">
  <h1>{t["h1"]}</h1>
  <p class="sub">{t["sub"]}</p>

  <div class="ok" data-trial-when="enabled">
    {L(t["short"])}
    <p style="margin:1rem 0 0"><a href="/trial" class="cta">{t["cta"]}</a></p>
  </div>
  <p class="note">{t["english_note"]}</p>

  <h2 id="what">{t["h_what"]}</h2>
{paras}

  <h2 id="how">{t["h_how"]}</h2>
  <ul>
{lis(t["how"])}
  </ul>

  <h2 id="logs">{t["h_keep"]}</h2>
  <ul>
{lis(t["keep"])}
  </ul>
  <p>{t["keep_proof"]}</p>

  <h2 id="pricing">{t["h_price"]}</h2>
  <div class="prices">
{cards}
  </div>
  <p class="muted">{L(t["price_note"])}</p>

  <h2 id="faq">{t["h_faq"]}</h2>
{faq}

  <div class="ok" style="margin-top:2.5rem" data-trial-when="enabled">
    <strong>{t["end_cta"]}</strong> {L(t["end_sub"])}
    <p style="margin:1rem 0 0"><a href="/trial" class="cta">{t["cta"]}</a></p>
  </div>

  <p class="muted langs">{t["other_langs"]}: {lang_links(code)}</p>
</main>
<script src="/trial-config.js"></script>
</body>
</html>
"""


def index_block():
    """The alternates block index.html carries, and the footer line."""
    return alternates()


def apply(check_only):
    pricing, days, tdevs, pdevs = api_constants()
    stale = []
    for code, _path, fn, _loc, _name in LANGS[1:]:
        p = os.path.join(WEB, fn)
        want = build(code, pricing, days, tdevs, pdevs)
        have = open(p, encoding="utf-8").read() if os.path.exists(p) else None
        if have is not None:
            # gen-seo.py owns the JSON-LD block; carry it over untouched.
            m = re.search(r"(?s)<!-- SEO:JSONLD -->.*?<!-- /SEO:JSONLD -->\n", have)
            if m:
                want = want.replace('<link rel="icon" href="/favicon.svg"',
                                    m.group(0) + '<link rel="icon" href="/favicon.svg"', 1)
        if have != want:
            stale.append(fn)
            if not check_only:
                open(p, "w", encoding="utf-8").write(want)
    # index.html: the same alternates block, kept identical.
    ip = os.path.join(WEB, "index.html")
    s = open(ip, encoding="utf-8").read()
    block = index_block()
    if BEGIN in s:
        new = s[:s.index(BEGIN)] + block + s[s.index(END) + len(END):]
    else:
        anchor = '<link rel="canonical" href="https://0trustvpn.com/">'
        new = s.replace(anchor, anchor + "\n" + block, 1)
    if new != s:
        stale.append("index.html")
        if not check_only:
            open(ip, "w", encoding="utf-8").write(new)
    if check_only:
        if stale:
            print("translated pages are out of date: " + ", ".join(stale)
                  + "\nrun scripts/gen-i18n.py, then scripts/gen-seo.py",
                  file=sys.stderr)
            return 1
        print(f"[ok] {len(LANGS) - 1} translated pages current")
    else:
        for fn in stale:
            print(f"  wrote {fn}")
    return 0


if __name__ == "__main__":
    sys.exit(apply("--check" in sys.argv))
