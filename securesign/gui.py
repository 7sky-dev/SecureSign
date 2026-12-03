import ctypes
import hashlib
import math
import os
import sys

from cryptography.hazmat.primitives import serialization
from PySide6.QtCore import (
    QAbstractAnimation,
    QEasingCurve,
    QObject,
    QPointF,
    QPropertyAnimation,
    QRectF,
    QRunnable,
    Qt,
    QThreadPool,
    QVariantAnimation,
    Signal,
)
from PySide6.QtGui import QColor, QFont, QIcon, QKeySequence, QPainter, QPalette, QPen, QShortcut
from PySide6.QtWidgets import (
    QApplication,
    QButtonGroup,
    QFileDialog,
    QFrame,
    QGraphicsOpacityEffect,
    QHBoxLayout,
    QLabel,
    QMessageBox,
    QPushButton,
    QStackedWidget,
    QVBoxLayout,
    QWidget,
)

from securesign import files, keys
from securesign.cli import ALGORITHMS

BG, SURFACE, TEXT, MUTED, LINE, GOLD, BAD = "#0b0b0c", "#141416", "#ececec", "#85858c", "#26262a", "#c9a54c", "#d0574e"
SANS = ["Segoe UI", "Inter", "Noto Sans", "DejaVu Sans"]
MONO = ["JetBrains Mono", "Cascadia Mono", "Consolas", "DejaVu Sans Mono"]
MAX_KEY_SIZE = 64 * 1024


def _css(families: list[str]) -> str:
    return ", ".join(f'"{f}"' for f in families)


STYLE = f"""
QWidget {{ color: {TEXT}; }}
QWidget#root {{ background: {BG}; }}
QLabel#wordmark {{ font-size: 17px; font-weight: 600; letter-spacing: 0.5px; }}
QLabel#label {{ color: {MUTED}; font-size: 12px; }}
QFrame#rule {{ background: {LINE}; }}
QPushButton#tab {{ background: transparent; border: none; border-bottom: 1px solid transparent;
                   padding: 6px 0; margin-left: 28px; color: {MUTED}; font-size: 14px; }}
QPushButton#tab:hover {{ color: {TEXT}; }}
QPushButton#tab:checked {{ color: {TEXT}; border-bottom-color: {GOLD}; }}
QLabel#title {{ font-size: 28px; font-weight: 600; }}
QLabel#lede {{ color: {MUTED}; font-size: 14px; }}
QFrame#card {{ background: {SURFACE}; border: 1px solid {LINE}; border-radius: 10px; }}
QFrame#card:hover {{ border-color: #3a3a40; }}
QFrame#card:focus {{ border-color: {GOLD}; }}
QFrame#card[error="true"] {{ border-color: {BAD}; }}
QLabel#cardTitle {{ font-size: 15px; font-weight: 600; }}
QLabel#cardEmpty {{ color: {MUTED}; }}
QLabel#cardMeta {{ color: {MUTED}; font-size: 12px; }}
QLabel#cardDetail {{ font-family: {_css(MONO)}; font-size: 12px; color: {GOLD}; }}
QLabel#cardDetail[error="true"] {{ color: {BAD}; font-family: {_css(SANS)}; }}
QPushButton#option {{ background: {SURFACE}; border: 1px solid {LINE}; border-radius: 10px; }}
QPushButton#option:hover {{ border-color: #3a3a40; }}
QPushButton#option:checked {{ border-color: {GOLD}; }}
QLabel#optionTitle {{ font-size: 15px; font-weight: 600; }}
QLabel#optionText {{ color: {MUTED}; font-size: 12px; }}
QPushButton#primary {{ background: {GOLD}; color: {BG}; border: none; border-radius: 8px; padding: 12px 26px;
                       font-size: 14px; font-weight: 600; }}
QPushButton#primary:hover {{ background: #d8b862; }}
QPushButton#primary:disabled {{ background: #4a4130; color: #8f846a; }}
QLabel#shortcut {{ color: #55555b; font-size: 12px; }}
QLabel#headline {{ font-size: 18px; font-weight: 600; }}
QLabel#detail {{ color: {MUTED}; font-size: 13px; }}
QPushButton#next {{ background: transparent; border: none; color: {GOLD}; padding: 6px 0; }}
QPushButton#next:hover {{ color: #e2c57a; }}
"""


def _repolish(widget: QWidget) -> None:
    widget.style().unpolish(widget)
    widget.style().polish(widget)


def _human_size(size: float) -> str:
    for unit in ("B", "KB", "MB", "GB"):
        if size < 1024 or unit == "GB":
            return f"{size:.0f} {unit}" if unit == "B" else f"{size:.1f} {unit}"
        size /= 1024


def describe_key(public_key) -> str:
    if keys.algorithm_of(public_key) == "rsa":
        name = f"RSA-{public_key.key_size}"
    else:
        name = "ECDSA " + {"secp256r1": "P-256"}.get(public_key.curve.name, public_key.curve.name)
    der = public_key.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    digest = hashlib.sha256(der).hexdigest().upper()[:20]
    return f"{name}  ·  {' '.join(digest[i:i + 4] for i in range(0, 20, 4))}"


class _Signals(QObject):
    done = Signal(object)
    failed = Signal(str)


class _Task(QRunnable):
    def __init__(self, work):
        super().__init__()
        self.work = work
        self.signals = _Signals()

    def run(self):
        try:
            result = self.work()
        except Exception as e:
            self.signals.failed.emit(str(e))
            return
        self.signals.done.emit(result)


class FileCard(QFrame):
    changed = Signal(str)

    def __init__(self, kind: str, placeholder: str):
        super().__init__(objectName="card", cursor=Qt.PointingHandCursor)
        self.kind = kind
        self._path = ""
        self._meta_text = ""
        self.error = False
        self.setAcceptDrops(True)
        self.setFocusPolicy(Qt.StrongFocus)
        self.empty = QLabel(placeholder, objectName="cardEmpty")
        self.title = QLabel(objectName="cardTitle", textFormat=Qt.PlainText)
        self.meta = QLabel(objectName="cardMeta", textFormat=Qt.PlainText)
        self.detail = QLabel(objectName="cardDetail", textFormat=Qt.PlainText)
        layout = QVBoxLayout(self)
        layout.setContentsMargins(18, 14, 18, 14)
        layout.setSpacing(3)
        for label in (self.empty, self.title, self.meta, self.detail):
            label.setAttribute(Qt.WA_TransparentForMouseEvents)
            layout.addWidget(label)
        self.refresh()

    def path(self) -> str:
        return self._path

    def valid(self) -> bool:
        return bool(self._path) and not self.error

    def set_path(self, path: str) -> None:
        self._path = path
        self.refresh()
        self.changed.emit(path)

    def flag(self, message: str) -> None:
        self._show_detail(message, error=True)

    def refresh(self) -> None:
        empty = not self._path
        self.empty.setVisible(empty)
        self.title.setVisible(not empty)
        if empty:
            self.meta.hide()
            self._show_detail("")
            self.setToolTip("")
            return
        folder, name = os.path.split(self._path)
        self.setToolTip(self._path)
        self.meta.show()
        self.title.setText(name)
        try:
            size = os.path.getsize(self._path)
            self._meta_text = f"{_human_size(size)}  ·  {folder}"
            self._show_detail(*self._inspect(size))
        except OSError:
            self._meta_text = folder
            self._show_detail("Nie można odczytać pliku.", error=True)
        self._elide_meta()

    def _inspect(self, size: int) -> tuple[str, bool]:
        if self.kind not in ("private", "public"):
            return "", False
        if size > MAX_KEY_SIZE:
            return "To nie wygląda na klucz PEM.", True
        try:
            if self.kind == "private":
                return describe_key(keys.load_private_key(self._path).public_key()), False
            return describe_key(keys.load_public_key(self._path)), False
        except ValueError:
            if self.kind == "private":
                return "To nie jest klucz prywatny PEM (albo ma hasło).", True
            return "To nie jest klucz publiczny PEM.", True

    def _show_detail(self, text: str, error: bool = False) -> None:
        self.error = error
        self.detail.setText(text)
        self.detail.setVisible(bool(text))
        self.detail.setProperty("error", error)
        self.setProperty("error", error)
        for widget in (self, self.detail):
            _repolish(widget)

    def _elide_meta(self) -> None:
        width = max(80, self.width() - 40)
        self.meta.setText(self.meta.fontMetrics().elidedText(self._meta_text, Qt.ElideMiddle, width))

    def resizeEvent(self, event):
        super().resizeEvent(event)
        if self._path:
            self._elide_meta()

    def browse(self) -> None:
        name_filter = {
            "private": "Klucze PEM (*.pem);;Wszystkie pliki (*)",
            "public": "Klucze PEM (*.pem);;Wszystkie pliki (*)",
            "sig": "Podpisy (*.sig);;Wszystkie pliki (*)",
        }.get(self.kind, "")
        path, _ = QFileDialog.getOpenFileName(self, "Wybierz plik", self._path or os.path.expanduser("~"), name_filter)
        if path:
            self.set_path(path)

    def mouseReleaseEvent(self, event):
        if event.button() == Qt.LeftButton and self.rect().contains(event.position().toPoint()):
            self.browse()

    def keyPressEvent(self, event):
        if event.key() in (Qt.Key_Space, Qt.Key_Return, Qt.Key_Enter):
            self.browse()
        else:
            super().keyPressEvent(event)

    def dragEnterEvent(self, event):
        if event.mimeData().hasUrls():
            event.acceptProposedAction()

    def dropEvent(self, event):
        self.set_path(event.mimeData().urls()[0].toLocalFile())


class ResultMark(QWidget):
    COLORS = {"ok": GOLD, "done": GOLD, "bad": BAD}

    def __init__(self):
        super().__init__()
        self.setFixedSize(132, 132)
        self.state = "idle"
        self.t, self.angle = 1.0, 0.0
        self.draw_in = QVariantAnimation(self)
        self.draw_in.setDuration(460)
        self.draw_in.setStartValue(0.0)
        self.draw_in.setEndValue(1.0)
        self.draw_in.setEasingCurve(QEasingCurve.OutCubic)
        self.draw_in.valueChanged.connect(self._set_t)
        self.spin = QVariantAnimation(self)
        self.spin.setDuration(1000)
        self.spin.setStartValue(0.0)
        self.spin.setEndValue(360.0)
        self.spin.setLoopCount(-1)
        self.spin.valueChanged.connect(self._set_angle)

    def _set_t(self, value):
        self.t = value
        self.update()

    def _set_angle(self, value):
        self.angle = value
        self.update()

    def show_state(self, state: str) -> None:
        self.state = state
        self.spin.stop()
        self.draw_in.stop()
        if state == "busy":
            self.spin.start()
        elif state in self.COLORS:
            self.draw_in.start()
        self.update()

    def paintEvent(self, event):
        p = QPainter(self)
        p.setRenderHint(QPainter.Antialiasing)
        r = min(self.width(), self.height()) / 2 - 4
        p.translate(self.width() / 2, self.height() / 2)
        box = QRectF(-r, -r, 2 * r, 2 * r)
        p.setPen(QPen(QColor(LINE), 1.5))
        p.drawEllipse(box)
        if self.state == "busy":
            p.setPen(self._pen(GOLD))
            p.drawArc(box, int(-self.angle * 16), 70 * 16)
        if self.state not in self.COLORS:
            return

        p.setPen(self._pen(self.COLORS[self.state]))
        p.drawArc(box, 90 * 16, int(-360 * 16 * self.t))
        s = r * 0.34
        if self.state == "bad":
            strokes = [[QPointF(-s, -s), QPointF(s, s)], [QPointF(s, -s), QPointF(-s, s)]]
        else:
            strokes = [[QPointF(-s, 0.05 * s), QPointF(-0.3 * s, 0.75 * s), QPointF(s, -0.65 * s)]]
        glyph_t = max(0.0, min(1.0, (self.t - 0.35) / 0.65))
        for points in strokes:
            self._draw_partial(p, points, glyph_t)

    @staticmethod
    def _pen(color: str) -> QPen:
        pen = QPen(QColor(color), 2)
        pen.setCapStyle(Qt.RoundCap)
        pen.setJoinStyle(Qt.RoundJoin)
        return pen

    @staticmethod
    def _draw_partial(p: QPainter, points: list[QPointF], t: float) -> None:
        segments = list(zip(points, points[1:]))
        lengths = [math.dist((a.x(), a.y()), (b.x(), b.y())) for a, b in segments]
        remaining = sum(lengths) * t
        for (a, b), length in zip(segments, lengths):
            if remaining <= 0:
                break
            f = min(1.0, remaining / length)
            p.drawLine(a, a + (b - a) * f)
            remaining -= length


class Page(QWidget):
    go = Signal(int)

    def __init__(self, title: str, lede: str, action: str):
        super().__init__()
        self.form = QVBoxLayout()
        self.form.setSpacing(8)
        self.button = QPushButton(action, objectName="primary", cursor=Qt.PointingHandCursor)
        self.button.clicked.connect(self.start)

        left = QVBoxLayout()
        left.setSpacing(0)
        left.addWidget(QLabel(title, objectName="title"))
        left.addSpacing(6)
        left.addWidget(QLabel(lede, objectName="lede", wordWrap=True))
        left.addSpacing(28)
        left.addLayout(self.form)
        left.addSpacing(20)
        actions = QHBoxLayout()
        actions.addWidget(self.button)
        actions.addSpacing(16)
        actions.addWidget(QLabel("Ctrl + Enter", objectName="shortcut"))
        actions.addStretch()
        left.addLayout(actions)
        left.addStretch()

        self.mark = ResultMark()
        self.headline = QLabel(objectName="headline", wordWrap=True, alignment=Qt.AlignHCenter, textFormat=Qt.PlainText)
        self.detail = QLabel(objectName="detail", wordWrap=True, alignment=Qt.AlignHCenter, textFormat=Qt.PlainText)
        self.detail.setTextInteractionFlags(Qt.TextSelectableByMouse)
        self.next = QPushButton(objectName="next", cursor=Qt.PointingHandCursor)
        self.next.clicked.connect(lambda: self.go.emit(self._next_page))
        self._next_page = 0
        right = QVBoxLayout()
        right.addStretch()
        right.addWidget(self.mark, alignment=Qt.AlignHCenter)
        right.addSpacing(24)
        right.addWidget(self.headline)
        right.addSpacing(6)
        right.addWidget(self.detail)
        right.addSpacing(10)
        right.addWidget(self.next, alignment=Qt.AlignHCenter)
        right.addStretch()
        panel = QWidget()
        panel.setFixedWidth(330)
        panel.setLayout(right)

        rule = QFrame(objectName="rule")
        rule.setFixedWidth(1)
        layout = QHBoxLayout(self)
        layout.setContentsMargins(48, 36, 36, 36)
        layout.setSpacing(36)
        layout.addLayout(left, 1)
        layout.addWidget(rule)
        layout.addWidget(panel)
        self.reset()

    def add_field(self, label: str, card: FileCard) -> None:
        self.form.addWidget(QLabel(label, objectName="label"))
        self.form.addWidget(card)
        self.form.addSpacing(8)
        card.changed.connect(self.reset)

    def reset(self) -> None:
        self.show_result("idle", "Tu pojawi się wynik", "")

    def require(self, *cards: FileCard) -> bool:
        missing = [card for card in cards if not card.valid()]
        for card in missing:
            if not card.path():
                card.flag("Wybierz plik.")
        return not missing

    def confirm_overwrite(self, paths: list[str]) -> bool:
        existing = [os.path.basename(p) for p in paths if os.path.exists(p)]
        if not existing:
            return True
        answer = QMessageBox.question(self, "Nadpisać pliki?", "Te pliki już istnieją i zostaną zastąpione:\n\n" + "\n".join(existing))
        return answer == QMessageBox.Yes

    def run(self, work, done) -> None:
        self.button.setEnabled(False)
        self.show_result("busy", "Chwileczkę…", "")
        self._task = _Task(work)
        self._task.signals.done.connect(lambda value: (self.button.setEnabled(True), done(value)))
        self._task.signals.failed.connect(
            lambda message: (self.button.setEnabled(True), self.show_result("bad", "Coś poszło nie tak", message))
        )
        QThreadPool.globalInstance().start(self._task)

    def show_result(self, state, headline, detail, next_text="", next_page=0) -> None:
        self.mark.show_state(state)
        self.headline.setText(headline)
        self.headline.setStyleSheet(f"color: {MUTED}; font-weight: 400; font-size: 14px;" if state in ("idle", "busy") else "")
        self.detail.setText(detail)
        self.detail.setVisible(bool(detail))
        self.next.setText(next_text)
        self.next.setVisible(bool(next_text))
        self._next_page = next_page

    def start(self):
        raise NotImplementedError


class AlgorithmOption(QPushButton):
    def __init__(self, algo: str, title: str, text: str):
        super().__init__(objectName="option", checkable=True, cursor=Qt.PointingHandCursor)
        self.algo = algo
        self.setMinimumHeight(84)
        layout = QVBoxLayout(self)
        layout.setContentsMargins(18, 12, 18, 12)
        layout.setSpacing(2)
        for value, name in ((title, "optionTitle"), (text, "optionText")):
            label = QLabel(value, objectName=name, wordWrap=True)
            label.setAttribute(Qt.WA_TransparentForMouseEvents)
            layout.addWidget(label)


class KeysPage(Page):
    generated = Signal(str, str)

    def __init__(self):
        super().__init__("Nowa para kluczy",
                         "Klucz prywatny zostaje u Ciebie. Publiczny dajesz tym, którzy mają sprawdzać Twoje podpisy.",
                         "Generuj klucze")
        row = QHBoxLayout()
        row.setSpacing(10)
        self.algos = QButtonGroup(self)
        for option in (
            AlgorithmOption("ecdsa", "ECDSA P-256", "Szybki, krótki podpis (~70 B)."),
            AlgorithmOption("rsa", "RSA-3072", "Klasyk z PSS, podpis 384 B."),
        ):
            self.algos.addButton(option)
            row.addWidget(option)
        self.algos.buttons()[0].setChecked(True)
        box = QWidget()
        box.setLayout(row)
        row.setContentsMargins(0, 0, 0, 0)
        self.form.addWidget(QLabel("Algorytm", objectName="label"))
        self.form.addWidget(box)
        self.form.addSpacing(8)
        self.form.addWidget(QLabel("Po kliknięciu wybierzesz nazwę i folder. Powstaną NAZWA.pem i NAZWA.pub.pem.", objectName="label"))
        self.last_base = os.path.expanduser("~/mojklucz")
        self.algos.buttonClicked.connect(self.reset)

    def start(self):
        path, _ = QFileDialog.getSaveFileName(self, "Zapisz klucze jako", self.last_base, options=QFileDialog.DontConfirmOverwrite)
        base = path.removesuffix(".pub.pem").removesuffix(".pem")
        if not base:
            return
        self.last_base = base
        private_path, public_path = f"{base}.pem", f"{base}.pub.pem"
        if not self.confirm_overwrite([private_path, public_path]):
            return
        algo = self.algos.checkedButton().algo

        def work():
            private_key = ALGORITHMS[algo].generate_keys()
            keys.save_private_key(private_key, private_path)
            keys.save_public_key(private_key.public_key(), public_path)
            return describe_key(private_key.public_key())

        def done(description):
            name = os.path.basename(base)
            self.show_result("done", "Klucze zapisane",
                             f"{name}.pem — prywatny, nie udostępniaj\n{name}.pub.pem — publiczny\n\n{description}",
                             "Podpisz plik  →", 1)
            self.generated.emit(private_path, public_path)

        self.run(work, done)


class SignPage(Page):
    signed = Signal(str, str)

    def __init__(self):
        super().__init__("Podpisz plik",
                         "Podpis trafi obok pliku jako PLIK.sig. Algorytm rozpoznam po kluczu.", "Podpisz")
        self.file = FileCard("file", "Upuść plik do podpisania albo kliknij")
        self.key = FileCard("private", "Upuść klucz prywatny (.pem) albo kliknij")
        self.add_field("Plik", self.file)
        self.add_field("Klucz prywatny", self.key)

    def start(self):
        if not self.require(self.file, self.key):
            return
        key_path, file_path = self.key.path(), self.file.path()
        sig_path = f"{file_path}.sig"
        if not self.confirm_overwrite([sig_path]):
            return

        def work():
            private_key = keys.load_private_key(key_path)
            algo = keys.algorithm_of(private_key)
            files.write_signature(ALGORITHMS[algo].sign(files.read_file(file_path), private_key), sig_path)
            return describe_key(private_key.public_key())

        def done(description):
            self.show_result("done", "Plik podpisany", f"{os.path.basename(sig_path)}\n\n{description}",
                             "Zweryfikuj podpis  →", 2)
            self.signed.emit(file_path, sig_path)

        self.run(work, done)


class VerifyPage(Page):
    def __init__(self):
        super().__init__("Sprawdź podpis",
                         "Czy plik podpisał właściciel klucza i czy od tamtej pory nikt go nie zmienił?", "Weryfikuj")
        self.file = FileCard("file", "Upuść podpisany plik albo kliknij")
        self.sig = FileCard("sig", "Upuść podpis (.sig) albo kliknij")
        self.pubkey = FileCard("public", "Upuść klucz publiczny (.pub.pem) albo kliknij")
        self.add_field("Plik", self.file)
        self.add_field("Podpis", self.sig)
        self.add_field("Klucz publiczny", self.pubkey)
        self.file.changed.connect(self.guess_signature)

    def guess_signature(self, file_path: str):
        if not self.sig.path() and os.path.isfile(f"{file_path}.sig"):
            self.sig.set_path(f"{file_path}.sig")

    def start(self):
        if not self.require(self.file, self.sig, self.pubkey):
            return
        key_path, file_path, sig_path = self.pubkey.path(), self.file.path(), self.sig.path()

        def work():
            public_key = keys.load_public_key(key_path)
            algorithm = ALGORITHMS[keys.algorithm_of(public_key)]
            return algorithm.verify(files.read_file(file_path), files.read_signature(sig_path), public_key)

        def done(valid):
            if valid:
                self.show_result("ok", "Podpis jest prawidłowy",
                                 "Plik nie zmienił się od podpisania i podpisał go właściciel tego klucza.")
            else:
                self.show_result("bad", "Podpis się nie zgadza",
                                 "Plik został zmieniony, podpis jest uszkodzony albo pochodzi z innego klucza.")

        self.run(work, done)


class MainWindow(QWidget):
    def __init__(self):
        super().__init__(objectName="root")
        self.setWindowTitle("SecureSign")
        self.resize(1060, 740)
        self.setMinimumWidth(980)

        self.pages = [KeysPage(), SignPage(), VerifyPage()]
        keys_page, sign_page, verify_page = self.pages
        keys_page.generated.connect(lambda private, public: (sign_page.key.set_path(private), verify_page.pubkey.set_path(public)))
        sign_page.signed.connect(lambda file, sig: (verify_page.file.set_path(file), verify_page.sig.set_path(sig)))

        self.stack = QStackedWidget()
        header = QHBoxLayout()
        header.setContentsMargins(48, 22, 48, 0)
        header.addWidget(QLabel("SecureSign", objectName="wordmark"))
        header.addStretch()
        self.tabs = QButtonGroup(self)
        for index, (page, text) in enumerate(zip(self.pages, ("Klucze", "Podpis", "Weryfikacja"))):
            self.stack.addWidget(page)
            page.go.connect(self.switch)
            tab = QPushButton(text, objectName="tab", checkable=True, cursor=Qt.PointingHandCursor)
            tab.clicked.connect(lambda _, i=index: self.switch(i))
            self.tabs.addButton(tab, index)
            header.addWidget(tab, alignment=Qt.AlignBottom)
        self.tabs.button(0).setChecked(True)

        rule = QFrame(objectName="rule")
        rule.setFixedHeight(1)
        layout = QVBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(0)
        layout.addLayout(header)
        layout.addSpacing(14)
        layout.addWidget(rule)
        layout.addWidget(self.stack, 1)

        for keys_combo in ("Ctrl+Return", "Ctrl+Enter"):
            QShortcut(QKeySequence(keys_combo), self, activated=self.start_current)
        for index in range(3):
            QShortcut(QKeySequence(f"Ctrl+{index + 1}"), self, activated=lambda i=index: self.switch(i))

    def start_current(self):
        page = self.stack.currentWidget()
        if page.button.isEnabled():
            page.start()

    def switch(self, index: int) -> None:
        self.tabs.button(index).setChecked(True)
        if index == self.stack.currentIndex():
            return
        page = self.pages[index]
        self.stack.setCurrentIndex(index)
        effect = QGraphicsOpacityEffect(page)
        page.setGraphicsEffect(effect)
        fade = QPropertyAnimation(effect, b"opacity", page)
        fade.setDuration(240)
        fade.setStartValue(0.0)
        fade.setEndValue(1.0)
        fade.setEasingCurve(QEasingCurve.OutCubic)
        fade.finished.connect(lambda: page.setGraphicsEffect(None))
        fade.start(QAbstractAnimation.DeleteWhenStopped)


def apply_theme(app: QApplication) -> None:
    app.setStyle("Fusion")
    base = QFont()
    base.setFamilies(SANS)
    base.setPixelSize(14)
    app.setFont(base)
    palette = app.palette()
    for role, color in ((QPalette.Window, BG), (QPalette.Base, SURFACE), (QPalette.Button, SURFACE),
                        (QPalette.Text, TEXT), (QPalette.WindowText, TEXT), (QPalette.ButtonText, TEXT),
                        (QPalette.Highlight, GOLD), (QPalette.HighlightedText, BG)):
        palette.setColor(role, QColor(color))
    app.setPalette(palette)
    app.setStyleSheet(STYLE)
    app.setWindowIcon(QIcon(os.path.join(os.path.dirname(__file__), "icon.svg")))


def main() -> int:
    if sys.platform == "win32":
        ctypes.windll.shell32.SetCurrentProcessExplicitAppUserModelID("SecureSign")
    app = QApplication(sys.argv)
    apply_theme(app)
    window = MainWindow()
    window.show()
    return app.exec()


if __name__ == "__main__":
    sys.exit(main())
