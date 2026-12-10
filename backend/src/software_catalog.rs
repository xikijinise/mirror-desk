use once_cell::sync::Lazy;
use regex::Regex;
use serde_json::{json, Value};

pub static SOFTWARE_CATALOG: Lazy<Vec<Value>> = Lazy::new(|| {
    vec![
        json!({
            "id": "localsend",
            "name": "LocalSend",
            "aliases": ["localsend", "局域网传输", "局域网快传"],
            "category": "文件传输",
            "platforms": ["Android", "iOS", "Windows", "macOS", "Linux"],
            "official": "https://localsend.org/download",
            "releases": "https://github.com/localsend/localsend/releases/latest",
            "repository": "https://github.com/localsend/localsend",
            "package_names": { "android": "org.localsend.localsend_app" },
            "fdroid_package": "org.localsend.localsend_app",
            "winget_id": "LocalSend.LocalSend",
            "notes": "开源跨平台局域网文件传输。优先使用官网、GitHub Releases、Winget 或 F-Droid。"
        }),
        json!({
            "id": "chrome",
            "name": "Google Chrome",
            "aliases": ["chrome", "谷歌浏览器", "google chrome"],
            "category": "浏览器",
            "platforms": ["Android", "iOS", "Windows", "macOS", "Linux"],
            "official": "https://www.google.com/chrome/",
            "help": "https://support.google.com/chrome/answer/95346?hl=zh-CN",
            "package_names": { "android": "com.android.chrome" },
            "android_mirror": "https://apkpure.com/google-chrome/com.android.chrome",
            "signer_sha256": ["f0fd6c5b410f25cb25c3b53346c8972fae30f8ee7411df910480ad6b2d60db83"],
            "winget_id": "Google.Chrome",
            "direct_downloads": [
                { "platform": "Windows", "architecture": "x64", "url": "https://dl.google.com/chrome/install/ChromeStandaloneSetup64.exe", "filename": "ChromeStandaloneSetup64.exe", "source": "Google 官方" },
                { "platform": "macOS", "architecture": "universal", "url": "https://dl.google.com/chrome/mac/universal/stable/GGRO/googlechrome.dmg", "filename": "googlechrome.dmg", "source": "Google 官方" },
                { "platform": "Linux", "architecture": "x64", "url": "https://dl.google.com/linux/direct/google-chrome-stable_current_amd64.deb", "filename": "google-chrome-stable_current_amd64.deb", "source": "Google 官方" }
            ],
            "notes": "桌面安装包从 Google Chrome 官网获取；移动端通常跳转官方应用商店。"
        }),
        json!({
            "id": "instagram",
            "name": "Instagram",
            "aliases": ["instagram", "ins", "照片墙"],
            "category": "社交",
            "platforms": ["Android", "iOS"],
            "official": "https://www.instagram.com/",
            "stores": { "android": "https://play.google.com/store/apps/details?id=com.instagram.android", "ios": "https://apps.apple.com/app/instagram/id389801252" },
            "package_names": { "android": "com.instagram.android" },
            "mirrors": [{ "source": "APKPure（第三方）", "url": "https://apkpure.com/instagram-android/com.instagram.android" }],
            "notes": "第三方目前可能仅提供 XAPK 分包，不能改后缀当作独立 APK；读取来源页寻找独立安装包，没有时如实说明。不要使用修改版。"
        }),
        json!({
            "id": "facebook",
            "name": "Facebook",
            "aliases": ["facebook", "脸书", "fb"],
            "category": "社交",
            "platforms": ["Android", "iOS", "Web"],
            "official": "https://www.facebook.com/",
            "stores": { "android": "https://play.google.com/store/apps/details?id=com.facebook.katana", "ios": "https://apps.apple.com/app/facebook/id284882215" },
            "package_names": { "android": "com.facebook.katana" },
            "mirrors": [{ "source": "APKPure（第三方）", "url": "https://apkpure.com/facebook/com.facebook.katana" }],
            "notes": "第三方可能只提供 XAPK 分包，需读取来源并确认包类型；不能把 XAPK 当成独立 APK。"
        }),
        json!({
            "id": "google-play-store",
            "name": "Google Play 商店",
            "aliases": ["play store", "google play", "谷歌商店", "Google三件套", "谷歌三件套"],
            "category": "Google 服务",
            "platforms": ["Android"],
            "official": "https://play.google.com/",
            "package_names": { "android": "com.android.vending" },
            "android_mirror": "https://apkpure.com/google-play-store/com.android.vending",
            "signer_sha256": ["f0fd6c5b410f25cb25c3b53346c8972fae30f8ee7411df910480ad6b2d60db83"],
            "mirrors": [{ "source": "APKPure（第三方）", "url": "https://apkpure.com/google-play-store/com.android.vending" }],
            "notes": "系统应用/商店组件；通常随 GApps 或厂商系统提供，不建议从随机 APK 站点下载。"
        }),
        json!({
            "id": "google-play-services",
            "name": "Google Play 服务",
            "aliases": ["google play services", "play services", "谷歌服务", "gms"],
            "category": "Google 服务",
            "platforms": ["Android"],
            "official": "https://play.google.com/store/apps/details?id=com.google.android.gms",
            "package_names": { "android": "com.google.android.gms" },
            "android_mirror": "https://apkpure.com/google-play-services/com.google.android.gms",
            "signer_sha256": ["f0fd6c5b410f25cb25c3b53346c8972fae30f8ee7411df910480ad6b2d60db83"],
            "mirrors": [{ "source": "APKPure（第三方）", "url": "https://apkpure.com/google-play-services/com.google.android.gms" }],
            "notes": "Google 移动服务的核心组件，版本需要匹配 Android 版本（SDK 级别，APKPure 链接中 sv= 必须小于等于设备 android_sdk）和 CPU 架构（nc= 包含设备架构）。"
        }),
        json!({
            "id": "google-services-framework",
            "name": "Google 服务框架",
            "aliases": ["google services framework", "gsf", "谷歌服务框架"],
            "category": "Google 服务",
            "platforms": ["Android"],
            "official": "https://source.android.com/",
            "package_names": { "android": "com.google.android.gsf" },
            "android_mirror": "https://apkpure.com/google-services-framework/com.google.android.gsf",
            "signer_sha256": ["f0fd6c5b410f25cb25c3b53346c8972fae30f8ee7411df910480ad6b2d60db83"],
            "mirrors": [
                { "source": "APKPure 历史版本（第三方）", "url": "https://apkpure.com/google-services-framework/com.google.android.gsf/versions" },
                { "source": "APKPure（第三方）", "url": "https://apkpure.com/google-services-framework/com.google.android.gsf" }
            ],
            "notes": "系统组件，APKPure 首页最新包为 Android 14（SDK 34）；低于 Android 14 的设备需读取 /versions 历史版本页，选择 min_sdk（versionCode/sv）小于等于设备 android_sdk 的版本。"
        }),
        json!({
            "id": "gboard",
            "name": "Gboard",
            "aliases": ["gboard", "谷歌键盘", "google keyboard"],
            "category": "输入法",
            "platforms": ["Android", "iOS"],
            "official": "https://play.google.com/store/apps/details?id=com.google.android.inputmethod.latin",
            "stores": { "ios": "https://apps.apple.com/app/gboard-a-google-keyboard/id1091700242" },
            "package_names": { "android": "com.google.android.inputmethod.latin" },
            "android_mirror": "https://apkpure.com/gboard-the-google-keyboard/com.google.android.inputmethod.latin",
            "signer_sha256": ["f0fd6c5b410f25cb25c3b53346c8972fae30f8ee7411df910480ad6b2d60db83"],
            "notes": "Android 可从指定 APKPure 镜像按需获取独立 APK；服务端核验包名、架构、完整性和 APK 签名，并明确标注第三方来源。"
        }),
        json!({
            "id": "termius",
            "name": "Termius",
            "aliases": ["termius", "ssh客户端", "ssh client"],
            "category": "远程连接",
            "platforms": ["Android", "iOS", "Windows", "macOS", "Linux"],
            "official": "https://termius.com/download",
            "platform_pages": { "android": "https://termius.com/download/android", "ios": "https://termius.com/download/ios", "windows": "https://termius.com/download/windows", "macos": "https://termius.com/download/macos", "linux": "https://termius.com/download/linux" },
            "package_names": { "android": "com.server.auditor.ssh.client" },
            "winget_id": "Termius.Termius",
            "mirrors": [{ "source": "APKPure（第三方）", "url": "https://apkpure.com/termius-ssh-and-sftp-client/com.server.auditor.ssh.client" }],
            "notes": "按平台读取官方页面获取下载链接。Android 第三方最新包可能是 XAPK，不能伪装成独立 APK。"
        }),
        json!({
            "id": "tiktok",
            "name": "TikTok",
            "aliases": ["tiktok", "抖音国际版", "国际抖音"],
            "category": "社交/视频",
            "platforms": ["Android", "iOS", "Web"],
            "official": "https://www.tiktok.com/download",
            "stores": { "android": "https://play.google.com/store/apps/details?id=com.zhiliaoapp.musically", "ios": "https://apps.apple.com/app/tiktok/id835599320" },
            "package_names": { "android": "com.zhiliaoapp.musically" },
            "android_mirror": "https://apkpure.com/tiktok-musically/com.zhiliaoapp.musically",
            "notes": "官方应用商店入口；地区可用性取决于商店和当地服务。"
        }),
        json!({
            "id": "mt-manager",
            "name": "MT 管理器",
            "aliases": ["mt管理器", "mt manager", "mt管理"],
            "category": "Android 工具",
            "platforms": ["Android"],
            "official": "https://mt2.cn/",
            "platform_pages": { "android": "https://mt2.cn/download/" },
            "package_names": { "android": "bin.mt.plus" },
            "mirrors": [{ "source": "APKPure（第三方）", "url": "https://apkpure.com/mt-manager/bin.mt.plus" }],
            "notes": "以 mt2.cn 官方站点为准；安装前核对签名和版本。"
        }),
        json!({
            "id": "flclash",
            "name": "FlClash",
            "aliases": ["flclash", "fl clash"],
            "category": "网络工具",
            "platforms": ["Android", "Windows", "macOS", "Linux"],
            "official": "https://github.com/chen08209/FlClash",
            "releases": "https://github.com/chen08209/FlClash/releases/latest",
            "repository": "https://github.com/chen08209/FlClash",
            "notes": "开源多平台客户端；按 CPU 架构选择 Release 资产。"
        }),
        json!({
            "id": "firefox",
            "name": "Mozilla Firefox",
            "aliases": ["firefox", "火狐浏览器"],
            "category": "浏览器",
            "platforms": ["Android", "iOS", "Windows", "macOS", "Linux"],
            "official": "https://www.mozilla.org/firefox/new/",
            "releases": "https://ftp.mozilla.org/pub/firefox/releases/",
            "package_names": { "android": "org.mozilla.firefox" },
            "signer_sha256": ["5004779088e7f988d5bc5cc5f8798febf4f8cd084a1b2a46efd4c8ee4aeaf211"],
            "winget_id": "Mozilla.Firefox",
            "notes": "桌面安装包和移动端入口均来自 Mozilla 官方。"
        }),
        json!({
            "id": "vlc",
            "name": "VLC",
            "aliases": ["vlc", "vlc播放器", "video lan"],
            "category": "媒体播放器",
            "platforms": ["Android", "iOS", "Windows", "macOS", "Linux"],
            "official": "https://www.videolan.org/vlc/",
            "releases": "https://get.videolan.org/vlc/",
            "package_names": { "android": "org.videolan.vlc" },
            "fdroid_package": "org.videolan.vlc",
            "signer_sha256": ["c8768d2cea0c4b622e419b4b4715981946821e4ebc035fb41776cad395a7f68e"],
            "winget_id": "VideoLAN.VLC",
            "notes": "跨平台开源播放器。"
        }),
        json!({
            "id": "telegram",
            "name": "Telegram",
            "aliases": ["telegram", "电报", "tg"],
            "category": "通讯",
            "platforms": ["Android", "iOS", "Windows", "macOS", "Linux"],
            "official": "https://telegram.org/apps",
            "package_names": { "android": "org.telegram.messenger" },
            "signer_sha256": ["49c1522548ebacd46ce322b6fd47f6092bb745d0f88082145caf35e14dcc38e1"],
            "winget_id": "Telegram.TelegramDesktop",
            "direct_downloads": [{ "platform": "Android", "architecture": "universal", "url": "https://telegram.org/dl/android/apk", "filename": "Telegram.apk", "source": "Telegram 官方" }],
            "notes": "Android 可从官网获取 APK；优先使用官方应用页面。"
        }),
        json!({
            "id": "signal",
            "name": "Signal",
            "aliases": ["signal", "signal messenger"],
            "category": "通讯",
            "platforms": ["Android", "iOS", "Windows", "macOS", "Linux"],
            "official": "https://signal.org/download/",
            "package_names": { "android": "org.thoughtcrime.securesms" },
            "signer_sha256": [
                "4be4f6cd5be844083e900279dc822af65a547fecc26aba7ff1f5203a45518cd8",
                "29f34e5f27f211b424bc5bf9d67162c0eafba2da35af35c16416fc446276ba26"
            ],
            "winget_id": "OpenWhisperSystems.Signal",
            "notes": "开源通讯应用，按平台使用官方页面。"
        }),
    ]
});

fn has_cjk(s: &str) -> bool {
    s.chars().any(|c| ('\u{4e00}'..='\u{9fff}').contains(&c))
}

fn has_platform(item: &Value, wanted_lower: &str) -> bool {
    if wanted_lower.is_empty() {
        return true;
    }
    item.get("platforms")
        .and_then(|v| v.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|p| p.as_str())
                .any(|p| p.to_lowercase() == wanted_lower)
        })
        .unwrap_or(false)
}

pub fn lookup_software(query: &str, platform: &str) -> Vec<Value> {
    let needle = query.trim().to_lowercase();
    let wanted_platform = platform.trim().to_lowercase();
    if needle.is_empty() {
        return Vec::new();
    }
    if matches!(needle.as_str(), "google三件套" | "谷歌三件套" | "gapps") {
        return SOFTWARE_CATALOG
            .iter()
            .filter(|item| {
                let id = item.get("id").and_then(|v| v.as_str()).unwrap_or("");
                matches!(
                    id,
                    "google-play-store" | "google-play-services" | "google-services-framework"
                ) && has_platform(item, &wanted_platform)
            })
            .cloned()
            .collect();
    }

    let mut scored: Vec<(i32, Value)> = Vec::new();
    for item in SOFTWARE_CATALOG.iter() {
        if !has_platform(item, &wanted_platform) {
            continue;
        }
        let mut names = Vec::new();
        if let Some(n) = item.get("name").and_then(|v| v.as_str()) {
            names.push(n.to_lowercase());
        }
        if let Some(id) = item.get("id").and_then(|v| v.as_str()) {
            names.push(id.to_lowercase());
        }
        if let Some(aliases) = item.get("aliases").and_then(|v| v.as_array()) {
            for a in aliases.iter().filter_map(|v| v.as_str()) {
                names.push(a.to_lowercase());
            }
        }

        let exact = names.iter().any(|n| n == &needle);
        let partial = names.iter().any(|name| {
            if name == &needle || (needle.chars().count() >= 2 && name.contains(&needle)) {
                return true;
            }
            if has_cjk(name) {
                return needle.contains(name);
            }
            let escaped = regex::escape(name);
            Regex::new(&format!(r"(?i)(^|[^a-z0-9]){escaped}($|[^a-z0-9])"))
                .map(|re| re.is_match(&needle))
                .unwrap_or(false)
        });
        if partial {
            let score = (if exact { 100 } else { 50 }) + 10;
            scored.push((score, item.clone()));
        }
    }

    scored.sort_by(|a, b| b.0.cmp(&a.0));
    scored.into_iter().take(8).map(|(_, item)| item).collect()
}

pub fn find_catalog_by_id(id: &str) -> Option<&'static Value> {
    SOFTWARE_CATALOG
        .iter()
        .find(|item| item.get("id").and_then(|v| v.as_str()) == Some(id))
}

pub fn find_catalog_by_package_name(package_name: &str) -> Option<&'static Value> {
    let pkg = package_name.trim();
    if pkg.is_empty() {
        return None;
    }
    SOFTWARE_CATALOG.iter().find(|item| {
        item.get("package_names")
            .and_then(|p| p.get("android"))
            .and_then(|v| v.as_str())
            == Some(pkg)
    })
}

pub fn get_known_signers(package_name: &str) -> Vec<String> {
    find_catalog_by_package_name(package_name)
        .and_then(|item| item.get("signer_sha256"))
        .and_then(|v| v.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|v| v.as_str())
                .map(|s| s.to_lowercase())
                .collect()
        })
        .unwrap_or_default()
}
