"""Certificat de l'hyperviseur contrôlé sur la connexion qui porte le secret : un faux serveur qui montre le bon certificat aux
premières connexions, puis le sien, ne reçoit ni mot de passe, ni session, ni ticket de console."""
import asyncio
import datetime
import hashlib
import socket
import ssl
import threading
import types

import pytest
import websockets
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from kbmc import vsphere

VERSIONS = (b'<?xml version="1.0"?><namespaces version="1.0"><namespace><name>urn:vim25</name><version>8.0.3.0</version></namespace>'
            b'</namespaces>')          # lu sans authentification par pyVmomi avant la connexion


def _certificat(d, nom):
    k = ec.generate_private_key(ec.SECP256R1())
    n = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, nom)])
    t = datetime.datetime(2026, 1, 1)
    c = (x509.CertificateBuilder().subject_name(n).issuer_name(n).public_key(k.public_key()).serial_number(1)
         .not_valid_before(t).not_valid_after(t + datetime.timedelta(days=9000)).sign(k, hashes.SHA256()))
    f = d / f'{nom}.pem'
    f.write_bytes(k.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
                  + c.public_bytes(serialization.Encoding.PEM))
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(f)
    der = c.public_bytes(serialization.Encoding.DER)
    return ctx, der


def _deux_points(h):
    return ':'.join(h.upper()[i:i + 2] for i in range(0, len(h), 2))


class Serveur:
    """Bon certificat aux « bonnes » premières connexions, un autre ensuite ; `vole` : ce que le faux a reçu en clair."""

    def __init__(self, d, bonnes):
        (self.vrai, der), (self.faux, _) = _certificat(d, 'vrai'), _certificat(d, 'faux')
        self.empreinte = _deux_points(hashlib.sha256(der).hexdigest())
        self.sha1 = _deux_points(hashlib.sha1(der).hexdigest())
        self.bonnes, self.connexions, self.recu, self.vole = bonnes, 0, [], []
        self.s = socket.create_server(('127.0.0.1', 0))
        self.port = self.s.getsockname()[1]
        threading.Thread(target=self._tourner, daemon=True).start()

    def _tourner(self):
        while True:
            try:
                c, _ = self.s.accept()
            except OSError:
                return
            self.connexions += 1
            ctx = self.vrai if self.connexions <= self.bonnes else self.faux
            try:
                c.settimeout(5)
                with ctx.wrap_socket(c, server_side=True) as t:
                    b = t.recv(65536)
                    if b:
                        (self.recu if ctx is self.vrai else self.vole).append(b)
                        t.sendall(b'HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: %d\r\n\r\n%s' % (len(VERSIONS), VERSIONS))
            except OSError:
                pass


@pytest.fixture
def serveur(tmp_path):
    faits = []

    def creer(bonnes):
        faits.append(Serveur(tmp_path, bonnes))
        return faits[-1]
    yield creer
    for s in faits:
        s.s.close()


def _hyp(s):
    return vsphere.Vsphere('127.0.0.1', 'u', 'mot-de-passe', s.empreinte, vsphere.Perimetre(), s.port)


@pytest.mark.parametrize('bonnes', [0, 1, 2])
def test_mot_de_passe_jamais_envoye_au_faux_serveur(serveur, bonnes):
    """1 : verifier_empreinte voit le vrai certificat ; 2 : la liste des versions lue par pyVmomi aussi."""
    s = serveur(bonnes)
    with pytest.raises(vsphere.ErreurHyperviseur):
        _hyp(s).si()
    assert s.connexions > bonnes and s.vole == []


def _session(monkeypatch, h):
    """Hyperviseur déjà connecté : le cookie de session part par /folder."""
    faux = types.SimpleNamespace(_stub=types.SimpleNamespace(cookie='vmware_soap_session=secret'))
    v = types.SimpleNamespace(CreateScreenshot_Task=lambda: None)
    monkeypatch.setattr(h, 'si', lambda: faux)
    monkeypatch.setattr(h, 'vm', lambda nom: v)
    monkeypatch.setattr(h, '_tache', lambda *a: '[ds] vm/vm-1.png')
    monkeypatch.setattr(h, 'supprimer_fichier', lambda *a: None)
    monkeypatch.setattr(vsphere, 'centre_de', lambda o: types.SimpleNamespace(name='dc'))


def test_cookie_de_session_jamais_envoye_au_faux_serveur(serveur, monkeypatch):
    s = serveur(1)
    h = _hyp(s)
    _session(monkeypatch, h)
    assert h.capture_ecran('vm') == VERSIONS and b'vmware_soap_session=secret' in s.recu[0]
    with pytest.raises(OSError, match='certificat inattendu'):
        h.capture_ecran('vm')
    assert s.vole == []


@pytest.mark.parametrize('quoi', ['empreinte', 'sha1'])
@pytest.mark.parametrize('bonnes', [0, 1])
def test_ticket_de_console_jamais_envoye_au_faux_hote(serveur, bonnes, quoi):
    """asyncio (websockets) : même contrôle, avec l'empreinte SHA-1 ou SHA-256 du ticket."""
    s = serveur(bonnes)

    async def ouvrir():
        async with websockets.connect(f'wss://127.0.0.1:{s.port}/ticket/secret', ssl=vsphere.contexte_epingle(getattr(s, quoi)),
                                      open_timeout=5):
            pass
    with pytest.raises((OSError, websockets.WebSocketException)) as e:
        asyncio.run(ouvrir())
    assert s.vole == [] and len(s.recu) == bonnes
    assert bonnes or 'certificat inattendu' in str(e.value)


def test_ticket_sans_empreinte_certificat_de_l_hote(monkeypatch):
    pem = ssl.DER_cert_to_PEM_cert(b'certificat')
    hote = types.SimpleNamespace(name='esx', config=types.SimpleNamespace(certificate=pem.encode()))
    v = types.SimpleNamespace(runtime=types.SimpleNamespace(powerState='poweredOn', host=hote),
                              AcquireTicket=lambda t: types.SimpleNamespace(host='', port=0, ticket='t', sslThumbprint=None))
    h = vsphere.Vsphere('vc', 'u', 'p', 'AA' * 32, vsphere.Perimetre())
    monkeypatch.setattr(h, 'vm', lambda nom: v)
    assert h.ticket_console('vm')['empreinte'] == hashlib.sha256(b'certificat').hexdigest().upper()
    hote.config.certificate = None
    with pytest.raises(vsphere.ErreurHyperviseur, match='absente'):
        vsphere.contexte_epingle(h.ticket_console('vm')['empreinte'])


def test_console_passe_par_le_contexte_epingle():
    import inspect

    from kbmc import bmcapp
    t = inspect.getsource(bmcapp)
    assert "ctx = contexte_epingle(tk['empreinte'])" in t and 'CERT_NONE' not in t
