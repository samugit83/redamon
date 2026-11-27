"""What of a sighting's text reaches the agent's own Vulnerability (plan §3.3, review B1).

The contract, decided per sighting rather than per substring:

- A credential-bearing sighting (its type or weakness, a credential attack, a
  known password of its analysis anywhere in its text, or the narrow text
  detector) never has its free text copied: the board gets a title built from
  the structured fields, a fixed sentence and no evidence. No part of the
  secret and no word of the model's text reaches the node.
- Any other sighting keeps its text byte for byte, except the analysis' known
  passwords and the token shapes of redact_secret_shapes. Proof lines that only
  look like credentials survive: sqlmap's `-p id`, a `-u <URL>`, an
  /etc/passwd read, an auth-bypass payload.

Every credential case of the reviewer's four probe scripts and of the third
review is here, and every must-not-mask case of the fourth probe.

Placeholders only (example.test, 192.0.2.0/24, invented passwords).

Run: ./agentic/run_tests.sh tests/test_finding_redaction.py
"""
import base64
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from cypherfix_triage.evidence import redact_secret_shapes  # noqa: E402
from orchestrator_helpers import finding_redaction as fr  # noqa: E402

S = "Winter2024!"
B64 = base64.b64encode(b"admin:Winter2024!").decode()

#: (text, the secret's parts). Each is a credential finding's text.
CREDENTIAL_CASES = [
    # probe 1
    ("[+] 192.0.2.10:22 - Success: 'admin:Winter2024!' 'uid=0(root)'", [S]),
    ("Login succeeded with admin:Winter2024!", [S]),
    ("Valid credentials found: admin / Winter2024!", [S]),
    ("Success: 'admin:correct horse battery'", ["horse battery"]),
    ("password: correct horse battery staple", ["horse battery"]),
    ("Success: 'admin:it\\'s0k!'", ["s0k"]),
    ('login admin password "pa\\"ss1"', ["ss1"]),
    ("valid login admin:admin on Tomcat manager", ["admin:admin"]),
    ("credentials tomcat:tomcat accepted", [":tomcat"]),
    ("default credentials admin:password work", [":password"]),
    ("POST login.php user=admin&pass=Winter2024%21 -> 302", ["Winter2024"]),
    ("http://admin:Winter%402024@192.0.2.10/manager", ["Winter%402024"]),
    ('response: {"username":"admin","password":"Winter2024!"}', [S, "Wint"]),
    ("{'username': 'admin', 'password': 'Winter2024!'}", [S]),
    ("hydra -l admin -p 'Winter2024!' ssh://192.0.2.10", [S]),
    ("hydra -l admin -p Winter2024! ssh://192.0.2.10", [S]),
    ("sshpass -p 'Winter2024!' ssh admin@192.0.2.10 id", [S]),
    ("mysql -u root -pWinter2024! -h 192.0.2.10", [S]),
    ("[22][ssh] host: 192.0.2.10   login: admin   password: Winter2024!", [S]),
    ("admin\tWinter2024!", [S]),
    ("user=admin pass=Winter2024!", [S]),
    ("the password is Winter2024!", [S]),
    ("pwd: Winter2024!", [S]),
    ("admin:$1$abc$Xyz0123456789abcdefghi", ["Xyz0123456789"]),
    ("Administrator:500:aad3b435b51404eeaad3b435b51404ee:31d6cfe0d16ae931b73c59d7e0c089c0:::",
     ["31d6cfe0d16ae931b73c59d7e0c089c0"]),
    ("Tomcat manager accessible with default credentials tomcat:s3cret", ["s3cret"]),
    ("dumped users table: admin:Winter2024!", [S]),
    # probe 2
    ("login admin password Winter2024!", [S]),
    ("username admin and password Winter2024!", [S]),
    ("creds: admin/Winter2024!", [S]),
    ("--password=Winter2024! accepted", [S]),
    ("--password Winter2024!", [S]),
    ("ftp> PASS Winter2024!", [S]),
    ("smbclient //192.0.2.10/c$ -U admin%Winter2024!", [S]),
    ("evil-winrm -i 192.0.2.10 -u admin -p Winter2024!", [S]),
    ("crackmapexec smb 192.0.2.10 -u admin -p 'Winter2024!' (Pwn3d!)", [S]),
    ("psexec.py admin:Winter2024!@192.0.2.10", [S]),
    ("curl -u admin:Winter2024! http://192.0.2.10/manager/html", [S]),
    ("medusa: ACCOUNT FOUND: [ssh] Host: 192.0.2.10 User: admin Password: Winter2024! [SUCCESS]", [S]),
    ('credential pair ("admin", "Winter2024!") works', [S]),
    ("user admin pass Winter2024!", [S]),
    ("Found: admin -> Winter2024!", [S]),
    # probe 3
    ("Password for admin: Winter2024!", [S]),
    ("creds found -> root:toor", ["toor"]),
    ("valid credentials 'svc_backup' / 'P@ss w0rd'", ["P@ss w0rd", "w0rd"]),
    ("Login succeeded with admin:P@ssw0rd@2024", ["P@ssw0rd"]),
    ("http://admin:P@ssw0rd@192.0.2.10/manager", ["P@ssw0rd"]),
    ("valid credentials admin:Pa:ss:2024", ["Pa:ss:2024", "ss:2024"]),
    ("password: Pa:ss:2024", ["Pa:ss:2024"]),
    ("export DB_PASSWORD=Winter2024!", [S, "Wint"]),
    ("Found .env:\nAPP_KEY=base64:QUJDREVGR0hJSktMTU5PUFFSU1RVVldY\nDB_USERNAME=app\nDB_PASSWORD=Winter2024!\n"
     "MAIL_PASSWORD=\"mail pass 9\"\nREDIS_PASSWORD=null", [S, "mail pass 9"]),
    (f"Authorization: Basic {B64} (decoded: admin:Winter2024!) accepted", [S, B64]),
    ("the Basic header decodes to admin:Winter2024!", [S]),
    ("hashcat -m 0 hashes.txt rockyou.txt\n5f4dcc3b5aa765d61d8327deb882cf99:Winter2024!", [S]),
    ("31d6cfe0d16ae931b73c59d7e0c089c0:Winter2024!", [S]),
    ("john --show hashes.txt\nadmin:Winter2024!:1000:1000::/home/admin:/bin/bash", [S]),
    ("Administrator:500:aad3b435b51404eeaad3b435b51404ee:8846f7eaee8fb117ad06bdd830b7586c:::",
     ["8846f7eaee8fb117ad06bdd830b7586c"]),
    ("WordPress login works: user admin, pass Winter2024!", [S]),
    ("id_rsa passphrase cracked: hunter22", ["hunter22"]),
    ("SSH credentials svc_backup:Spring#2024 valid on 192.0.2.10", ["Spring#2024"]),
    ("Redis AUTH Winter2024! accepted", [S]),
    ("USER anonymous / PASS anon@example.test logged in", ["anon@example.test"]),
    ("SNMP community string 'privateComm' allows write", ["privateComm"]),
    ("| 1 | admin | Winter2024! | admin@example.test |", [S]),
    ('{"user":{"login":"admin","pwd":"Winter2024!"}}', [S]),
    ("db:\n  user: app\n  password: Winter2024!", [S]),
    # the third review
    ("root:$6$saltsalt$hashhashhash:19000:0:99999:7:::", ["hashhashhash"]),
    # the fourth review and probe 5
    ("MYSQL_ROOT_PASSWORD=Winter2024!", [S, "Wint"]),
    ("SPRING_DATASOURCE_PASSWORD=Winter2024!", [S, "Wint"]),
    ("export DB_ADMIN_PASSWORD='Winter2024!'", [S, "Wint"]),
    ("/proc/self/environ: PATH=/usr/bin\x00MYSQL_ROOT_PASSWORD=Winter2024!\x00HOSTNAME=web01", [S, "Wint"]),
    ("RCE: env -> MYSQL_ROOT_PASSWORD=Winter2024! HOSTNAME=web01", [S]),
    ("GET /view?f=../config.php -> $db_pass = 'Winter2024!';", [S]),
    ("read /var/www/.htpasswd: admin:$apr1$x8kq1$Gk8fJ9yQ3n2ZpQe1yR8s0/", ["Gk8fJ9yQ3n2ZpQe1yR8s0"]),
    ("| 1 | admin | $P$BZlPX7NIx8MYpXokBW2AGsN7i.aUOt0 | admin@example.test |", ["BZlPX7NIx8MYpXokBW2AGsN7i"]),
    ("phpBB user admin hash $H$9abcdefghijklmnopqrstuvwxyz0123", ["9abcdefghijklmnopqrstuvwxyz"]),
    ("dumped users.csv:\nid,username,password\n1,admin,Winter2024!\n2,bob,Hunter#22", [S, "Hunter#22"]),
    ("Exfiltrated users (id, email, password_hash): 1,a@example.test,5f4dcc3b5aa765d61d8327deb882cf99",
     ["5f4dcc3b5aa765d61d8327deb882cf99"]),
    ("Database: app\nTable: users\n| id | username | password    |\n| 1  | admin    | Winter2024! |", [S]),
    ("UNION SELECT username,password FROM users -> admin|Winter2024!, bob|Hunter#22", [S, "Hunter#22"]),
    ("' UNION SELECT user,pass FROM accounts-- returned: admin Winter2024!", [S]),
    ('SSRF to 169.254.169.254 returned {"AccessKeyId":"ASIAEXAMPLEKEY123456",'
     '"SecretAccessKey":"wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY","Token":"IQoJb3JpZ2luX2VjEXAMPLE"}',
     ["wJalrXUtnFEMI", "IQoJb3JpZ2luX2VjEXAMPLE"]),
    ("{{config}} leaked SECRET_KEY='s3cr3t-Example-Key-99'", ["s3cr3t-Example-Key-99"]),
    ("/.git/config exposes url = https://deploy:ghp_EXAMPLEexampleEXAMPLE1234@github.com/org/repo",
     ["ghp_EXAMPLEexampleEXAMPLE1234"]),
    ("POST /login user=admin&pass=Winter2024%21", ["Winter2024"]),
    ('GET /api/users/2 returned {"email":"victim@example.test","session_token":"0123456789abcdef0123456789abcdef"}',
     ["0123456789abcdef0123456789abcdef"]),
    # chained arrows: the first pair must not swallow the next one's user
    ("dumped -> svc -> Svc.Pass.77", ["Svc.Pass.77"]),
    ("valid -> admin -> Adm1n#2024", ["Adm1n#2024"]),
    ("found admin / svc / Svc.Pass.77", ["Svc.Pass.77"]),
]

#: Credential texts no word gives away: only a label, a credential attack or a
#: known password makes them credential-bearing.
NEEDS_A_LABEL = {"admin\tWinter2024!", "| 1 | admin | Winter2024! | admin@example.test |"}

#: Proof lines that only look like credentials (probe 4, and probe 1's keep list).
MUST_KEEP = [
    "uid=0(root) gid=0(root) groups=0(root)",
    "GET /a?x=1 HTTP/1.1\nHost: app.example.test\nHTTP/1.1 200 OK",
    "IPv6 target 2001:db8::1 port 22, fe80::1%eth0",
    "2024-05-01T12:30:45Z request at 12:30:45.123",
    "C:\\Windows\\System32\\cmd.exe /c whoami -> nt authority\\system",
    "sha256:e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855 digest matched",
    "Server: Apache/2.4.41 (Ubuntu)\nX-Powered-By: PHP/7.4.3",
    '{"id": 42, "name": "widget", "status": "ok", "items": [1,2,3], "url": "https://app.example.test:8443/x"}',
    "sqlmap identified: Parameter: id (GET) Type: boolean-based blind Payload: id=1 AND 5432=5432",
    "sqlmap -u 'https://app.example.test/item?id=1' -p id --dbs\nback-end DBMS: MySQL >= 5.0",
    "sqlmap -u https://app.example.test/item?id=1 -p id --batch",
    "Command injection: GET /ping?host=127.0.0.1;id -> uid=33(www-data) gid=33(www-data)",
    "RCE confirmed: curl 'http://app.example.test/cmd.php?c=id' returned uid=33(www-data)",
    "Successfully read /etc/passwd: root:x:0:0:root:/root:/bin/bash",
    "LFI: GET /view?file=../../../../etc/passwd HTTP/1.1 -> root:x:0:0:root:/root:/bin/bash",
    "cat /etc/passwd | head -1 returned root:x:0:0:root:/root:/bin/bash",
    "SQLi auth bypass: POST /login username=admin&password=' OR '1'='1 -> 302 Location: /dashboard",
    "SQLi in the login form: username=admin'-- logged in as admin without a password",
    "SSTI: {{7*7}} rendered 49; {{config.items()}} leaked SECRET_KEY",
    "nmap -p 22,80,443 192.0.2.10\n22/tcp open ssh OpenSSH 8.2p1",
    "ssh -p 2222 -l www-data 192.0.2.10 failed; port 2222 open",
    "Time: 0.42s, ratio 3:1, version 1.2.3:4, error ERR:5001",
    "XSS: <script>alert(document.domain)</script> reflected in q",
    "Deserialization gadget: ysoserial CommonsCollections5 'touch /tmp/pwned' -> file created",
    "Valid JWT accepted: header alg:none, role:admin granted",
    "found admin panel at /admin: 200 OK",
    "ffuf -u https://app.example.test/FUZZ -w common.txt -mc 200",
    "gobuster dir -u https://app.example.test -w common.txt",
    "nuclei -u https://app.example.test -t cves/",
    "GET / HTTP/1.1 200 OK", "https://app.example.test:8443/admin", "192.0.2.10:22 open",
    "Module: exploit/unix/ftp/vsftpd_234_backdoor", "Target port: 443", "Session established: 1",
    "Compromised account: admin", "time: 12:30:45", "Content-Type: text/html; charset=utf-8",
    "error code ERR:5001x", "a/b / c/d",
    # the fourth review: injection proofs whose payload names a password field
    "sqlmap -u 'https://app.example.test/login' --data 'username=a&password=b' -p username",
    "POST /login username=admin'--&password=x -> 302 Location: /dashboard",
    '{"username":"admin","password":{"$ne":null}} -> 200',
    "POST /login username=admin&password=x' OR 1=1-- -> 302",
    # the fifth review: a login form's injection proof, whose page reads like a pair
    "POST /login username=admin' OR 1=1-- -> Welcome back, admin",
    "POST /login username=admin'-- -> Dashboard rendered for admin",
    "GET /login.php?user=admin'%23 -> HTTP 200, session for admin",
    "SQLi on login form: ' OR '1'='1 -> Logged in as administrator",
    "sqlmap -u https://app.example.test/login --forms --batch -> Parameter: username (POST) is vulnerable",
    "sqlmap -r login.req --data 'user=test&pass=test' --batch -> Parameter: user (POST)",
    # ... and the word credentials where it names none
    "Access-Control-Allow-Credentials: true",
    "GET /api/admin/users without credentials -> 200",
    "no credentials required for /actuator/env",
    "fetch('/api/me', {credentials: 'include'}) returned the victim's profile",
    'fetch("/api/me", {"credentials": "include"})',
    "xhr.withCredentials = true reflected Origin: https://evil.example.test",
]
#: The same, where only the token shapes change (they read `secret…: x` as an
#: assignment and mask a JWT): (text, what must survive beside them).
MUST_KEEP_APART_FROM_TOKENS = [
    ('{"access_token":"eyJhbGciOiJub25lIn0.eyJyb2xlIjoiYWRtaW4ifQ.x"} accepted with alg:none',
     "accepted with alg:none"),
    ("IAM role allows secretsmanager:GetSecretValue on every secret", "IAM role allows secretsmanager:GetS"),
]

LOCATION = "https://app.example.test"


def credential(text, **kw):
    kw.setdefault("finding_type", "credential_found")
    kw.setdefault("weakness", "default_credentials")
    kw.setdefault("category", kw["weakness"])
    return fr.clean_finding_text(text, text, text, location=LOCATION, **kw)


def other(text, **kw):
    kw.setdefault("finding_type", "vulnerability_confirmed")
    kw.setdefault("weakness", "sqli")
    return fr.clean_finding_text(text, text, text, category=kw["weakness"], **kw)


class ACredentialBearingSightingIsTemplated(unittest.TestCase):
    def test_no_part_of_any_secret_and_no_free_text_reaches_the_board(self):
        for text, parts in CREDENTIAL_CASES:
            with self.subTest(text=text):
                clean = credential(text)
                self.assertTrue(clean.credential_bearing)
                stored = " ".join((clean.title, clean.description, clean.evidence))
                for part in parts:
                    self.assertNotIn(part, stored)
                self.assertEqual((clean.title, clean.description, clean.evidence),
                                 ("Default credentials on https://app.example.test", fr.CREDENTIAL_DESCRIPTION, ""))
                self.assertNotIn("admin", stored, "the username is not written either")

    def test_the_detector_alone_classifies_every_case_a_word_gives_away(self):
        for text, _ in CREDENTIAL_CASES:
            if text in NEEDS_A_LABEL:
                continue
            with self.subTest(text=text):
                self.assertTrue(fr.has_credential_signal(text))
                self.assertTrue(other(text).credential_bearing, "a SQLi label does not save it")

    def test_the_rest_needs_a_label_a_credential_attack_or_a_known_password(self):
        for text in NEEDS_A_LABEL:
            with self.subTest(text=text):
                self.assertFalse(fr.has_credential_signal(text))
                self.assertTrue(credential(text).credential_bearing)
                self.assertTrue(other(text, credential_attack=True).credential_bearing)
        self.assertTrue(other("| 1 | admin | Winter2024! |", known_secrets=[S]).credential_bearing)

    def test_the_classification_rules(self):
        self.assertTrue(fr.is_credential_bearing(["x"], finding_type=" Credential_Found "))
        for weakness in ("default_credentials", "weak_credentials", "credential_exposure"):
            self.assertTrue(fr.is_credential_bearing(["x"], finding_type="vulnerability_confirmed", weakness=weakness))
        self.assertTrue(fr.is_credential_bearing(["x"], finding_type="exploit_success", credential_attack=True))
        self.assertFalse(fr.is_credential_bearing(["x"], finding_type="exploit_success", weakness="rce"))
        self.assertFalse(fr.is_credential_bearing(["x"], finding_type="access_gained", weakness="sqli"))

    def test_three_texts_are_one_body(self):
        """Probe 3: a known password in any of them makes the sighting templated."""
        texts = ["Brute force success on 192.0.2.10:22", "Compromised account: admin\nEvidence: logged in",
                 "ssh admin@192.0.2.10 with 'Winter 2024!' -> uid=0(root)"]
        self.assertTrue(fr.is_credential_bearing(texts, known_secrets=["Winter 2024!"]))
        self.assertEqual(fr.redact_finding_texts(texts, known_secrets=["Winter 2024!"]),
                         [fr.CREDENTIAL_WITHHELD] * 3)
        later = ["Exploit success: brute_force on 192.0.2.10", "",
                 "sshpass -p 'Winter2024!' ssh admin@192.0.2.10 id\nuid=1000(admin)\nlater: echo Winter2024! | sudo -S id"]
        self.assertEqual(fr.redact_finding_texts(later), [fr.CREDENTIAL_WITHHELD] * 3)


class ADataExfiltrationIsAlwaysTemplated(unittest.TestCase):
    """Review round 4, item 1: a dump's rows reach the board as nothing but a
    fixed sentence, whatever they hold."""

    DUMPS = [
        "dumped users.csv:\nid,username,password\n1,admin,Winter2024!\n2,bob,Hunter#22",
        "Exfiltrated users (id, email, password_hash): 1,a@example.test,5f4dcc3b5aa765d61d8327deb882cf99",
        "| 1 | admin | $P$BZlPX7NIx8MYpXokBW2AGsN7i.aUOt0 | admin@example.test |",
        "| 1 | admin | Winter2024! | admin@example.test |",
        "Downloaded 1,204 customer records (names, emails, order totals)",
    ]

    def test_every_dump_by_its_type(self):
        for text in self.DUMPS:
            with self.subTest(text=text):
                clean = fr.clean_finding_text(text, text, text, finding_type="data_exfiltration", weakness="sqli",
                                              category="sqli", location=LOCATION)
                self.assertEqual((clean.title, clean.description, clean.evidence),
                                 ("SQL injection on https://app.example.test", fr.EXFILTRATION_DESCRIPTION, ""))

    def test_its_own_title_and_sentence(self):
        clean = fr.clean_finding_text("x", "y", "z", finding_type="data_exfiltration", category="other",
                                      location="192.0.2.10:3306")
        self.assertEqual(clean.title, "Data exfiltration on 192.0.2.10:3306")
        self.assertIn("exfiltrated data", clean.description)
        self.assertNotIn("credentials", clean.description)


class TheTemplate(unittest.TestCase):
    def test_the_title_names_the_weakness_and_the_service(self):
        self.assertEqual(fr.credential_title("weak_credentials", "credential_found", "192.0.2.10:22"),
                         "Weak credentials on 192.0.2.10:22")
        self.assertEqual(fr.credential_title("other", "credential_found", "192.0.2.10:22"),
                         "Credentials found on 192.0.2.10:22")
        self.assertEqual(fr.credential_title("other", "exploit_success", "https://app.example.test"),
                         "Successful credential attack on https://app.example.test")
        self.assertEqual(fr.credential_title("auth_bypass", "vulnerability_confirmed", ""), "Authentication bypass")
        self.assertEqual(fr.credential_title("other", "vulnerability_confirmed", "h"), "Finding involving credentials on h")

    def test_the_location(self):
        self.assertEqual(fr.location_label("https://app.example.test:8443", "app.example.test", 8443),
                         "https://app.example.test:8443")
        self.assertEqual(fr.location_label("", "192.0.2.10", 22), "192.0.2.10:22")
        self.assertEqual(fr.location_label("", "2001:db8::1", 22), "[2001:db8::1]:22")
        self.assertEqual(fr.location_label("", "app.example.test", None), "app.example.test")
        self.assertEqual(fr.location_label(), "")


class EveryOtherSightingKeepsItsText(unittest.TestCase):
    def test_proof_lines_come_out_byte_identical(self):
        for text in MUST_KEEP:
            with self.subTest(text=text):
                clean = other(text)
                self.assertFalse(clean.credential_bearing)
                self.assertEqual((clean.title, clean.description, clean.evidence), (text, text, text))

    def test_where_only_the_token_shapes_change(self):
        for text, kept in MUST_KEEP_APART_FROM_TOKENS:
            with self.subTest(text=text):
                clean = other(text)
                self.assertFalse(clean.credential_bearing)
                self.assertEqual(clean.evidence, redact_secret_shapes(text))
                self.assertIn(kept, clean.evidence)

    def test_on_an_rce_exploit_too(self):
        for text in MUST_KEEP:
            with self.subTest(text=text):
                clean = other(text, finding_type="exploit_success", weakness="rce")
                self.assertEqual(clean.evidence, text)

    def test_only_the_token_shapes_change(self):
        text = "replayed with Authorization: Bearer abcdefghijklmnopqrstuvwxyz0123 then sqlmap -p id"
        clean = other(text)
        self.assertFalse(clean.credential_bearing)
        self.assertEqual(clean.evidence, redact_secret_shapes(text))
        self.assertIn("sqlmap -p id", clean.evidence)

    def test_an_etc_passwd_read_survives_the_token_shapes(self):
        """redact_secret_shapes alone reads `passwd: root:x...` as an assignment;
        it is not changed (the review bundle's hash is built on it), the path
        is set aside around it."""
        text = "Successfully read /etc/passwd: root:x:0:0:root:/root:/bin/bash"
        self.assertNotEqual(redact_secret_shapes(text), text)
        self.assertEqual(other(text).evidence, text)


class TheKnownPasswords(unittest.TestCase):
    def test_a_sighting_that_quotes_one_is_templated(self):
        clean = other(f"logged in after the spray with {S}; dumped the orders", known_secrets=[S])
        self.assertTrue(clean.credential_bearing)
        self.assertEqual(clean.evidence, "")
        self.assertNotIn(S, clean.title + clean.description)

    def test_every_spelling_is_found_and_masked(self):
        for text in (f'a "{S}" b', "b Winter2024%21", "c Winter2024\\!", '{"p": "Winter2024!"}', "e Winter2024%2521"):
            with self.subTest(text=text):
                self.assertTrue(fr.contains_known_secret(text, [S]))
                self.assertNotIn("Winter2024", fr.mask_known_secrets(text, [S]))

    def test_a_short_one_only_as_a_whole_word(self):
        self.assertEqual(fr.mask_known_secrets("pw ab works; abc ab.", ["ab"]), "pw [REDACTED] works; abc [REDACTED].")
        self.assertFalse(fr.contains_known_secret("abc only", ["ab"]))

    def test_a_password_that_does_not_appear_changes_nothing(self):
        text = "sqlmap -u https://app.example.test/item?id=1 -p id --batch"
        clean = other(text, known_secrets=[S, None, ""])
        self.assertEqual((clean.credential_bearing, clean.evidence), (False, text))


class TheEarlierPasswordsAreOnlyTheStrongOnes(unittest.TestCase):
    """A password recorded earlier in the chat is dropped when it is weak (short,
    a common word, all digits) or, under eight characters, a plain lowercase
    word: a public default would blank unrelated proof lines. A short value
    that looks like a password is kept."""

    def test_defaults_and_plain_words_are_dropped(self):
        self.assertEqual(fr.strong_earlier_secrets(
            ["admin", "root", "x", "tomcat", "8080", "password", "Password", "12345678", "toor",
             "shadow", "monkey", "123456", "letmein", "", None]), [])

    def test_short_values_that_look_like_passwords_are_kept(self):
        self.assertEqual(fr.strong_earlier_secrets(["Summer1", "abc123", "Xk9#mQ2", "Summer24"]),
                         ["Summer1", "abc123", "Xk9#mQ2", "Summer24"])

    def test_long_values_are_kept_once_in_order(self):
        self.assertEqual(fr.strong_earlier_secrets(["Winter2024!", "  Spr1ngTide#88 ", "Winter2024!", "admin"]),
                         ["Winter2024!", "Spr1ngTide#88"])

    def test_a_plain_word_of_eight_or_more_is_kept(self):
        # From eight characters a lowercase word is kept: it is no default.
        self.assertEqual(fr.EARLIER_SECRET_MIN_LENGTH, 8)
        self.assertEqual(fr.strong_earlier_secrets(["sunflower", "monkeys"]), ["sunflower"])


class TheTextOnlyView(unittest.TestCase):
    """redact_finding_text(s), for a caller with no structured fields to build
    a title from: a credential is withheld whole, anything else kept."""

    def test_it_withholds_a_credential_and_keeps_anything_else(self):
        self.assertEqual(fr.redact_finding_text("hydra -l admin -p X9!pw ssh://192.0.2.10"), fr.CREDENTIAL_WITHHELD)
        self.assertEqual(fr.redact_finding_text("anything at all", credentials=True), fr.CREDENTIAL_WITHHELD)
        self.assertEqual(fr.redact_finding_text("sqlmap -u https://app.example.test/?id=1 -p id"),
                         "sqlmap -u https://app.example.test/?id=1 -p id")


class TheDetectorIsNarrow(unittest.TestCase):
    def test_what_only_looks_like_a_credential(self):
        for text in ("cat /etc/passwd", "GET /etc/passwd HTTP/1.1", "username=admin&password=' OR '1'='1",
                     "&password=%27 OR 1=1", "logged in without a password", "tests pass on every endpoint",
                     "pass the hash with NTLM", "password reset page found", "alg:none accepted",
                     "sqlmap -p id", "nmap -p 22 192.0.2.10", "ssh -p 2222 192.0.2.10", "ffuf -u https://x/FUZZ",
                     "curl -u 'https://app.example.test/' -s", "leaked SECRET_KEY", "git clone git@example.test:org/r"):
            with self.subTest(text=text):
                self.assertFalse(fr.has_credential_signal(text))

    def test_an_arrow_or_slash_pair_needs_a_digit_or_a_symbol(self):
        """Review round 5: `-> Welcome back` beside a login form is a page."""
        self.assertFalse(fr.has_credential_signal("valid login -> Welcome back, admin"))
        self.assertFalse(fr.has_credential_signal("found admin / Dashboard"))
        for text in ("Found: admin -> Winter2024!", "creds found -> root:toor", "valid login admin / Hunter#22"):
            with self.subTest(text=text):
                self.assertTrue(fr.has_credential_signal(text))

    def test_login_is_a_pair_word_only_as_a_word(self):
        self.assertTrue(fr.has_credential_signal("login with admin:Winter2024!"))
        for text in ("POST /login admin:Winter2024x", "login.php admin:Winter2024x", "GET login?x admin:Winter2024x"):
            with self.subTest(text=text):
                self.assertFalse(fr.has_credential_signal(text))

    def test_a_password_field_needs_a_real_value(self):
        """Review round 4, item 3: a dummy, an operator or an injection payload
        in a password field is the proof of another flaw."""
        for text in ("&password=b", "&password=x' OR 1=1--", "&pass=", '"password":{"$ne":null}',
                     '"password":"x"', '"password":"\' or 1=1--"', "&password=%27%20OR%20%271%27%3D%271"):
            with self.subTest(text=text):
                self.assertFalse(fr.has_credential_signal(text))
        for text in ("&pass=Winter2024%21", '"password":"Winter2024!"', "?pwd=Hunter%2322"):
            with self.subTest(text=text):
                self.assertTrue(fr.has_credential_signal(text))

    def test_the_bundle_s_redaction_is_unchanged(self):
        self.assertIn(S, redact_secret_shapes(f"Success: 'admin:{S}'"),
                      "redact_secret_shapes is left alone: the review bundle's hash depends on it")


if __name__ == "__main__":
    unittest.main()
