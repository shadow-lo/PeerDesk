//! The few texts shown from the Rust side, in every language of the app: the
//! tray menu, its tooltip, the connection bar's title and one question. The web pages have
//! their own (app/src/i18n). Each language is one row, so a new one does not
//! compile until it has every text.

use std::sync::atomic::{AtomicUsize, Ordering};

/// One language: its code, the primary language ID Windows gives it, and the
/// texts in the order of [`Text`].
struct Row(Lang, &'static str, u16, [&'static str; 6]);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Lang {
    En,
    Tr,
    Es,
    Fr,
    De,
    It,
    Pt,
    Ru,
    Zh,
    Ja,
    Ko,
    Ar,
    Hi,
    Id,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Text {
    /// Tray menu.
    Open,
    CopyId,
    Quit,
    /// Tray tooltip while someone is connected; `{peer}` is their name.
    ConnectedTo,
    /// The connection bar's name on its taskbar button.
    BarTitle,
    /// Asked as administrator before devices get full access; `{devices}` is
    /// their names and IDs.
    AllowAdmin,
}

/// In the order of [`Lang`]. The same codes as `LANGS` in app/src/i18n/index.ts.
#[rustfmt::skip]
const ROWS: [Row; 14] = [
    Row(Lang::En, "en", 0x09, ["Open PeerDesk", "Copy my ID", "Quit", "PeerDesk: connected to {peer}", "PeerDesk connection", "These devices will be able to use this computer as an administrator:\n\n{devices}\n\nAllow this only if every one of them is yours or somebody's you trust, and you asked for it just now.\n\nAllow?"]),
    Row(Lang::Tr, "tr", 0x1f, ["PeerDesk'i aç", "ID'mi kopyala", "Çık", "PeerDesk: {peer} ile bağlı", "PeerDesk bağlantısı", "Bu cihazlar bu bilgisayarı yönetici olarak kullanabilecek:\n\n{devices}\n\nYalnızca hepsi senin ya da güvendiğin birinin cihazıysa ve bunu az önce sen istediysen izin ver.\n\nİzin verilsin mi?"]),
    Row(Lang::Es, "es", 0x0a, ["Abrir PeerDesk", "Copiar mi ID", "Salir", "PeerDesk: conectado con {peer}", "Conexión de PeerDesk", "Estos dispositivos podrán usar este equipo como administrador:\n\n{devices}\n\nPermítelo solo si todos son tuyos o de alguien de confianza y acabas de pedirlo tú.\n\n¿Permitir?"]),
    Row(Lang::Fr, "fr", 0x0c, ["Ouvrir PeerDesk", "Copier mon ID", "Quitter", "PeerDesk : connecté à {peer}", "Connexion PeerDesk", "Ces appareils pourront utiliser cet ordinateur en tant qu'administrateur :\n\n{devices}\n\nN'acceptez que s'ils sont tous à vous ou à une personne de confiance et si vous venez de le demander.\n\nAutoriser ?"]),
    Row(Lang::De, "de", 0x07, ["PeerDesk öffnen", "Meine ID kopieren", "Beenden", "PeerDesk: verbunden mit {peer}", "PeerDesk-Verbindung", "Diese Geräte können diesen Computer dann als Administrator benutzen:\n\n{devices}\n\nErlaube das nur, wenn alle dir oder jemandem gehören, dem du vertraust, und du es gerade selbst wolltest.\n\nErlauben?"]),
    Row(Lang::It, "it", 0x10, ["Apri PeerDesk", "Copia il mio ID", "Esci", "PeerDesk: connesso a {peer}", "Connessione PeerDesk", "Questi dispositivi potranno usare questo computer come amministratore:\n\n{devices}\n\nConsenti solo se sono tutti tuoi o di persone fidate e se l'hai appena chiesto tu.\n\nConsentire?"]),
    Row(Lang::Pt, "pt", 0x16, ["Abrir o PeerDesk", "Copiar meu ID", "Sair", "PeerDesk: conectado a {peer}", "Conexão do PeerDesk", "Estes dispositivos poderão usar este computador como administrador:\n\n{devices}\n\nPermita apenas se todos forem seus ou de alguém em quem você confia e se você acabou de pedir isso.\n\nPermitir?"]),
    Row(Lang::Ru, "ru", 0x19, ["Открыть PeerDesk", "Скопировать мой ID", "Выход", "PeerDesk: подключено к {peer}", "Подключение PeerDesk", "Эти устройства смогут пользоваться этим компьютером как администратор:\n\n{devices}\n\nРазрешайте, только если все они ваши или принадлежат тем, кому вы доверяете, и вы сами только что об этом попросили.\n\nРазрешить?"]),
    Row(Lang::Zh, "zh", 0x04, ["打开 PeerDesk", "复制我的 ID", "退出", "PeerDesk：已连接到 {peer}", "PeerDesk 连接", "以下设备将能以管理员身份使用这台电脑：\n\n{devices}\n\n仅当它们全都属于你或你信任的人，并且刚才是你自己提出的请求时才允许。\n\n允许吗？"]),
    Row(Lang::Ja, "ja", 0x11, ["PeerDesk を開く", "自分の ID をコピー", "終了", "PeerDesk: {peer} と接続中", "PeerDesk の接続", "次のデバイスは、このコンピューターを管理者として使えるようになります。\n\n{devices}\n\nすべてが自分か信頼できる人のデバイスで、たった今自分で求めた場合にだけ許可してください。\n\n許可しますか？"]),
    Row(Lang::Ko, "ko", 0x12, ["PeerDesk 열기", "내 ID 복사", "종료", "PeerDesk: {peer}에 연결됨", "PeerDesk 연결", "다음 장치가 이 컴퓨터를 관리자로 사용할 수 있게 됩니다.\n\n{devices}\n\n모두 내 장치이거나 신뢰하는 사람의 장치이고, 방금 직접 요청한 경우에만 허용하세요.\n\n허용할까요?"]),
    Row(Lang::Ar, "ar", 0x01, ["فتح PeerDesk", "نسخ معرّفي", "إنهاء", "PeerDesk: متصل بـ {peer}", "اتصال PeerDesk", "ستتمكن هذه الأجهزة من استخدام هذا الكمبيوتر كمسؤول:\n\n{devices}\n\nاسمح بذلك فقط إذا كانت كلها لك أو لشخص تثق به، وكنت أنت من طلب ذلك الآن.\n\nهل تسمح؟"]),
    Row(Lang::Hi, "hi", 0x39, ["PeerDesk खोलें", "मेरी ID कॉपी करें", "बंद करें", "PeerDesk: {peer} से कनेक्टेड", "PeerDesk कनेक्शन", "ये डिवाइस इस कंप्यूटर को व्यवस्थापक के रूप में इस्तेमाल कर सकेंगे:\n\n{devices}\n\nअनुमति तभी दें जब ये सभी आपके या आपके भरोसेमंद व्यक्ति के हों और आपने अभी खुद यह माँगा हो।\n\nअनुमति दें?"]),
    Row(Lang::Id, "id", 0x21, ["Buka PeerDesk", "Salin ID saya", "Keluar", "PeerDesk: terhubung ke {peer}", "Koneksi PeerDesk", "Perangkat ini akan dapat memakai komputer ini sebagai administrator:\n\n{devices}\n\nIzinkan hanya jika semuanya milik Anda atau orang yang Anda percayai, dan Anda sendiri yang baru saja memintanya.\n\nIzinkan?"]),
];

impl Lang {
    /// `Settings::language`: a code, or "auto" for the system's.
    pub fn from_setting(setting: &str) -> Self {
        ROWS.iter()
            .find(|r| r.1 == setting)
            .map_or_else(system, |r| r.0)
    }

    pub fn code(self) -> &'static str {
        ROWS[self as usize].1
    }
}

/// `text` in the language in use.
pub fn t(text: Text) -> &'static str {
    ROWS[CURRENT.load(Ordering::Relaxed)].3[text as usize]
}

/// Index in [`ROWS`].
static CURRENT: AtomicUsize = AtomicUsize::new(0);

/// The language in use.
pub fn current() -> Lang {
    ROWS[CURRENT.load(Ordering::Relaxed)].0
}

/// Use the language `Settings::language` asks for.
pub fn set(setting: &str) {
    CURRENT.store(Lang::from_setting(setting) as usize, Ordering::Relaxed);
}

/// The language Windows is shown in, English when PeerDesk does not speak it.
#[allow(unsafe_code)]
pub fn system() -> Lang {
    #[cfg(windows)]
    let found = {
        // SAFETY: takes nothing, only reads the user's display language.
        let id = unsafe { windows::Win32::Globalization::GetUserDefaultUILanguage() };
        // The low 10 bits of a LANGID are the primary language.
        ROWS.iter().find(|r| r.2 == id & 0x3ff)
    };
    #[cfg(not(windows))]
    let found = {
        let l = std::env::var("LC_ALL")
            .or_else(|_| std::env::var("LANG"))
            .unwrap_or_default();
        ROWS.iter().find(|r| l.starts_with(r.1))
    };
    found.map_or(Lang::En, |r| r.0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn setting_wins_over_system() {
        assert_eq!(Lang::from_setting("tr"), Lang::Tr);
        assert_eq!(Lang::from_setting("en"), Lang::En);
        assert_eq!(Lang::from_setting("ar"), Lang::Ar);
        assert_eq!(Lang::from_setting("auto"), system());
        assert_eq!(Lang::from_setting("xx"), system());
    }

    #[test]
    fn rows_are_in_order_and_complete() {
        for (i, row) in ROWS.iter().enumerate() {
            assert_eq!(row.0 as usize, i, "{}", row.1);
            assert_eq!(row.0.code(), row.1);
            assert!(row.3.iter().all(|s| !s.is_empty()), "{}", row.1);
            for (text, has) in row.3.iter().zip([false, false, false, true, false]) {
                assert_eq!(text.contains("{peer}"), has, "{}: {text}", row.1);
            }
            assert!(row.3[5].contains("{devices}"), "{}", row.1);
            assert_eq!(ROWS.iter().filter(|r| r.2 == row.2).count(), 1);
        }
    }
}
