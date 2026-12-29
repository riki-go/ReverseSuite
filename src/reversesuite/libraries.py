"""Which known libraries and SDKs a file contains, with the evidence and version when stated.

A match means the code is in the file, not that the app uses it. Shrinkers rename code, so
a library that is not listed may still be there.
"""
from __future__ import annotations

import json
import re
import zipfile
from collections import Counter
from dataclasses import dataclass, field
from io import BytesIO
from typing import Dict, Iterable, List, Set, Tuple

MAX_METADATA_BYTES = 8 * 1024 * 1024
MIN_OTHER_CLASSES = 10
MIN_CLASSES_FOR_SHAPE = 200
VERSION_RE = re.compile(r"\d[\w.+\-]{0,60}\Z")

ADS, ANALYTICS, CRASH, PUSH = "Advertising", "Analytics and tracking", "Crash reporting", "Push messages"
SIGN_IN, PAY, MAPS, NET = "Sign-in and social", "Payments", "Maps", "Networking"
MEDIA, DATA, CRYPTO, FRAMEWORK = "Images and media", "Data and storage", "Security and crypto", "App framework"
UI, LANGUAGE, ML, TOOLS = "User interface", "Language and runtime", "Machine learning", "Utilities"
DECLARED, OTHER = "Declared dependency", "Not identified"

# (category, name, Java packages, iOS frameworks, Objective-C classes, native file names)
_TABLE = (
    (ADS, "Google Mobile Ads (AdMob)", "com.google.android.gms.ads", "GoogleMobileAds", "GADMobileAds GADBannerView GADRequest", ""),
    (ADS, "Meta Audience Network", "com.facebook.ads", "FBAudienceNetwork", "FBAdView FBAdSettings", ""),
    (ADS, "Unity Ads", "com.unity3d.ads com.unity3d.services.ads", "UnityAds", "UnityAds", ""),
    (ADS, "AppLovin", "com.applovin", "AppLovinSDK", "ALSdk", ""),
    (ADS, "ironSource", "com.ironsource", "IronSource", "IronSource", ""),
    (ADS, "Vungle", "com.vungle", "VungleSDK VungleAdsSDK", "VungleSDK", ""),
    (ADS, "Chartboost", "com.chartboost", "ChartboostSDK", "Chartboost", ""),
    (ADS, "InMobi", "com.inmobi", "InMobiSDK", "IMSdk", ""),
    (ADS, "Pangle", "com.bytedance.sdk.openadsdk", "PAGAdSDK BUAdSDK", "PAGSdk BUAdSDKManager", ""),
    (ADS, "Mintegral", "com.mbridge.msdk com.mintegral.msdk", "MTGSDK", "MTGSDK", ""),
    (ADS, "MoPub", "com.mopub", "MoPubSDK", "MoPub", ""),
    (ANALYTICS, "Google Analytics for Firebase", "com.google.firebase.analytics com.google.android.gms.measurement",
     "FirebaseAnalytics GoogleAppMeasurement", "FIRAnalytics APMMeasurement", ""),
    (ANALYTICS, "Google Analytics", "com.google.android.gms.analytics", "GoogleAnalytics", "GAITracker", ""),
    (ANALYTICS, "Facebook App Events", "com.facebook.appevents", "", "FBSDKAppEvents", ""),
    (ANALYTICS, "AppsFlyer", "com.appsflyer", "AppsFlyerLib", "AppsFlyerLib", ""),
    (ANALYTICS, "Adjust", "com.adjust.sdk", "Adjust AdjustSdk", "ADJConfig ADJEvent", ""),
    (ANALYTICS, "Branch", "io.branch", "Branch BranchSDK", "BranchUniversalObject", ""),
    (ANALYTICS, "Kochava", "com.kochava", "KochavaTracker", "KVATracker", ""),
    (ANALYTICS, "Singular", "com.singular.sdk", "Singular", "SingularConfig", ""),
    (ANALYTICS, "Mixpanel", "com.mixpanel.android", "Mixpanel", "MixpanelPeople", ""),
    (ANALYTICS, "Amplitude", "com.amplitude", "Amplitude AmplitudeSwift", "AMPIdentify", ""),
    (ANALYTICS, "Segment", "com.segment.analytics", "Segment", "SEGAnalytics", ""),
    (ANALYTICS, "Flurry", "com.flurry", "Flurry_iOS_SDK", "FlurrySessionBuilder", ""),
    (ANALYTICS, "Umeng", "com.umeng", "UMCommon", "UMConfigure", ""),
    (ANALYTICS, "AppMetrica", "com.yandex.metrica io.appmetrica.analytics", "AppMetricaCore YandexMobileMetrica", "YMMYandexMetrica AMAAppMetrica", ""),
    (ANALYTICS, "CleverTap", "com.clevertap.android", "CleverTapSDK", "CleverTap", ""),
    (ANALYTICS, "Braze", "com.braze com.appboy", "BrazeKit", "Appboy", ""),
    (ANALYTICS, "Matomo", "org.matomo.sdk", "MatomoTracker", "", ""),
    (ANALYTICS, "PostHog", "com.posthog", "PostHog", "", ""),
    (CRASH, "Firebase Crashlytics", "com.google.firebase.crashlytics com.crashlytics", "FirebaseCrashlytics Crashlytics", "FIRCrashlytics", "libcrashlytics.so"),
    (CRASH, "Sentry", "io.sentry", "Sentry", "SentrySDK SentryClient", "libsentry.so sentry.dll"),
    (CRASH, "Bugsnag", "com.bugsnag", "Bugsnag", "BugsnagClient", "libbugsnag-ndk.so"),
    (CRASH, "ACRA", "org.acra", "", "", ""),
    (CRASH, "Microsoft App Center", "com.microsoft.appcenter", "AppCenter AppCenterCrashes", "MSACAppCenter", ""),
    (CRASH, "Instabug", "com.instabug", "Instabug InstabugSDK", "Instabug", ""),
    (CRASH, "New Relic", "com.newrelic", "NewRelic NewRelicAgent", "NewRelicAgent", ""),
    (CRASH, "Datadog", "com.datadog.android", "DatadogCore", "", ""),
    (PUSH, "Firebase Cloud Messaging", "com.google.firebase.messaging", "FirebaseMessaging", "FIRMessaging", ""),
    (PUSH, "OneSignal", "com.onesignal", "OneSignal OneSignalFramework", "OneSignal", ""),
    (PUSH, "Airship", "com.urbanairship", "AirshipKit AirshipCore", "UAirship", ""),
    (PUSH, "Huawei Push", "com.huawei.hms.push", "", "", ""),
    (SIGN_IN, "Facebook SDK", "com.facebook.login com.facebook.share com.facebook.internal", "FBSDKCoreKit FBSDKLoginKit", "FBSDKApplicationDelegate FBSDKLoginManager", ""),
    (SIGN_IN, "Google Sign-In", "com.google.android.gms.auth.api.signin", "GoogleSignIn", "GIDSignIn", ""),
    (SIGN_IN, "Firebase Authentication", "com.google.firebase.auth", "FirebaseAuth", "FIRAuth", ""),
    (SIGN_IN, "LINE SDK", "com.linecorp.linesdk", "LineSDK", "", ""),
    (SIGN_IN, "WeChat SDK", "com.tencent.mm.opensdk", "", "WXApi", ""),
    (SIGN_IN, "Auth0", "com.auth0.android", "Auth0", "", ""),
    (SIGN_IN, "AppAuth", "net.openid.appauth", "AppAuth", "OIDAuthState", ""),
    (PAY, "Google Play Billing", "com.android.billingclient", "", "", ""),
    (PAY, "Stripe", "com.stripe.android", "Stripe StripeCore StripePayments", "STPAPIClient", ""),
    (PAY, "PayPal", "com.paypal", "PayPalCheckout", "", ""),
    (PAY, "Braintree", "com.braintreepayments", "BraintreeCore", "BTAPIClient", ""),
    (PAY, "RevenueCat", "com.revenuecat.purchases", "RevenueCat Purchases", "RCPurchases", ""),
    (PAY, "Adyen", "com.adyen.checkout", "Adyen", "", ""),
    (MAPS, "Google Maps", "com.google.android.gms.maps", "GoogleMaps", "GMSMapView", ""),
    (MAPS, "Mapbox", "com.mapbox", "MapboxMaps Mapbox", "MGLMapView", ""),
    (MAPS, "osmdroid", "org.osmdroid", "", "", ""),
    (NET, "OkHttp", "okhttp3 com.squareup.okhttp", "", "", ""),
    (NET, "Retrofit", "retrofit2", "", "", ""),
    (NET, "Volley", "com.android.volley", "", "", ""),
    (NET, "Ktor", "io.ktor", "", "", ""),
    (NET, "gRPC", "io.grpc", "gRPC grpc", "GRPCCall", ""),
    (NET, "Apollo GraphQL", "com.apollographql", "Apollo", "", ""),
    (NET, "Socket.IO", "io.socket", "SocketIO", "", ""),
    (NET, "Cronet", "org.chromium.net", "Cronet", "", ""),
    (NET, "Alamofire", "", "Alamofire", "", ""),
    (NET, "AFNetworking", "", "AFNetworking", "AFHTTPSessionManager AFURLSessionManager", ""),
    (NET, "libcurl", "", "", "", "libcurl.so libcurl.dll libcurl-x64.dll"),
    (MEDIA, "ExoPlayer / Media3", "com.google.android.exoplayer2 androidx.media3", "", "", ""),
    (MEDIA, "Glide", "com.bumptech.glide", "", "", ""),
    (MEDIA, "Picasso", "com.squareup.picasso", "", "", ""),
    (MEDIA, "Coil", "coil coil3", "", "", ""),
    (MEDIA, "Fresco", "com.facebook.fresco com.facebook.drawee", "", "", ""),
    (MEDIA, "SDWebImage", "", "SDWebImage", "SDWebImageManager", ""),
    (MEDIA, "Kingfisher", "", "Kingfisher", "", ""),
    (MEDIA, "Nuke", "", "Nuke", "", ""),
    (MEDIA, "ZXing", "com.google.zxing", "ZXingObjC", "ZXBarcodeFormat ZXMultiFormatReader", ""),
    (MEDIA, "FFmpeg", "com.arthenica", "ffmpegkit libavcodec", "", r"(lib)?avcodec(-\d+)?\.(so|dll) libffmpeg.so ffmpeg.dll"),
    (MEDIA, "OpenCV", "org.opencv", "opencv2", "", r"libopencv_\w+\.so opencv_\w+\.dll"),
    (MEDIA, "SDL", "org.libsdl.app", "SDL2 SDL3", "", "libSDL2.so SDL2.dll SDL3.dll"),
    (DATA, "Room", "androidx.room androidx.room3", "", "", ""),
    (DATA, "Realm", "io.realm", "Realm RealmSwift", "RLMRealm", "librealm-jni.so"),
    (DATA, "SQLCipher", "net.sqlcipher net.zetetic", "SQLCipher", "", "libsqlcipher.so"),
    (DATA, "SQLite", "", "", "", "sqlite3.dll libsqliteX.so libsqliteJni.so"),
    (DATA, "Firebase Realtime Database / Firestore", "com.google.firebase.database com.google.firebase.firestore", "FirebaseFirestore FirebaseDatabase", "FIRFirestore FIRDatabase", ""),
    (DATA, "Gson", "com.google.gson", "", "", ""),
    (DATA, "Moshi", "com.squareup.moshi", "", "", ""),
    (DATA, "Jackson", "com.fasterxml.jackson", "", "", ""),
    (DATA, "Protocol Buffers", "com.google.protobuf", "Protobuf SwiftProtobuf", "GPBMessage", r"libprotobuf(-lite)?\.(so|dll)"),
    (DATA, "MMKV", "com.tencent.mmkv", "MMKV", "MMKV", "libmmkv.so"),
    (DATA, "GRDB", "", "GRDB", "", ""),
    (DATA, "ZIPFoundation", "", "ZIPFoundation", "", ""),
    (DATA, "Lucene", "org.apache.lucene", "", "", ""),
    (CRYPTO, "Bouncy Castle", "org.bouncycastle org.spongycastle", "", "", ""),
    (CRYPTO, "Google Tink", "com.google.crypto.tink", "Tink", "TINKAead", ""),
    (CRYPTO, "Conscrypt", "org.conscrypt", "", "", r"libconscrypt\w*\.so"),
    (CRYPTO, "libsodium", "com.goterl.lazysodium org.libsodium", "Sodium", "", "libsodium.so libsodium.dll"),
    (CRYPTO, "OpenSSL", "", "OpenSSL openssl", "", r"lib(ssl|crypto)(-?[\d_]+)?(-x64|-arm64)?\.(so|dll) libeay32.dll ssleay32.dll"),
    (CRYPTO, "RootBeer (root detection)", "com.scottyab.rootbeer", "", "", ""),
    (FRAMEWORK, "Flutter", "io.flutter", "Flutter", "FlutterViewController FlutterEngine", "libflutter.so flutter_windows.dll"),
    (FRAMEWORK, "React Native", "com.facebook.react", "React hermes", "RCTBridge RCTRootView", r"libreactnative\w*\.so libhermes\.so"),
    (FRAMEWORK, "Unity", "com.unity3d.player", "UnityFramework", "UnityAppController", "libunity.so libil2cpp.so UnityPlayer.dll GameAssembly.dll"),
    (FRAMEWORK, "Unreal Engine", "com.epicgames.unreal com.epicgames.ue4", "", "", "libUE4.so libUnreal.so"),
    (FRAMEWORK, "Godot", "org.godotengine", "", "", "libgodot_android.so"),
    (FRAMEWORK, "Cocos2d-x", "org.cocos2dx com.cocos", "", "", r"libcocos2d\w*\.so libcocos.so"),
    (FRAMEWORK, "libGDX", "com.badlogic.gdx", "", "", "libgdx.so"),
    (FRAMEWORK, ".NET / Xamarin / MAUI", "mono.android com.xamarin crc64", "Xamarin", "", r"libmonodroid\.so libmonosgen-2\.0\.so libxamarin-app\.so mscoree\.dll"),
    (FRAMEWORK, "Apache Cordova", "org.apache.cordova", "Cordova", "CDVViewController", ""),
    (FRAMEWORK, "Capacitor", "com.getcapacitor", "Capacitor", "CAPBridgeViewController", ""),
    (FRAMEWORK, "Kivy / python-for-android", "org.kivy.android", "", "", r"libpython3\.\d+\.so"),
    (FRAMEWORK, "Qt", "org.qtproject.qt org.qtproject.qt5", "QtCore", "", r"libQt[56]Core\w*\.so Qt[56]Core\.dll"),
    (FRAMEWORK, "Electron / Chromium Embedded", "", "", "", "libcef.dll electron.exe"),
    (FRAMEWORK, "Microsoft Edge WebView2", "", "", "", "WebView2Loader.dll"),
    (FRAMEWORK, "Steamworks", "", "", "", "steam_api.dll steam_api64.dll"),
    (UI, "AndroidX", "androidx", "", "", ""),
    (UI, "Android Support Library", "android.support", "", "", ""),
    (UI, "Jetpack Compose", "androidx.compose org.jetbrains.compose", "", "", ""),
    (UI, "Material Components", "com.google.android.material", "MaterialComponents", "MDCButton", ""),
    (UI, "Lottie", "com.airbnb.lottie", "Lottie", "LOTAnimationView", ""),
    (UI, "Markwon", "io.noties.markwon", "", "", ""),
    (UI, "Groupie", "com.xwray.groupie", "", "", ""),
    (UI, "SnapKit", "", "SnapKit", "", ""),
    (UI, "Texture (AsyncDisplayKit)", "", "AsyncDisplayKit", "ASDisplayNode", ""),
    (UI, "TapTargetView", "com.getkeepsafe.taptargetview", "", "", ""),
    (LANGUAGE, "Kotlin", "kotlin", "", "", ""),
    (LANGUAGE, "Kotlin coroutines", "kotlinx.coroutines", "", "", ""),
    (LANGUAGE, "Kotlin serialization", "kotlinx.serialization", "", "", ""),
    (LANGUAGE, "Java core library desugaring", "j$", "", "", ""),
    (LANGUAGE, "Rhino JavaScript", "org.mozilla.javascript", "", "", ""),
    (LANGUAGE, "Visual C++ runtime", "", "", "", r"msvcp\d+\.dll vcruntime\d+(_\d)?\.dll msvcr\d+\.dll"),
    (LANGUAGE, "MFC", "", "", "", r"mfc\d+u?\.dll"),
    (LANGUAGE, "Python", "", "Python", "", r"python3\d*\.dll"),
    (ML, "TensorFlow Lite", "org.tensorflow.lite", "TensorFlowLiteC TensorFlowLite", "TFLInterpreter", r"libtensorflowlite\w*\.so"),
    (ML, "ML Kit", "com.google.mlkit", "MLKitCommon", "", ""),
    (ML, "ONNX Runtime", "ai.onnxruntime", "onnxruntime", "", "libonnxruntime.so onnxruntime.dll"),
    (ML, "PyTorch", "org.pytorch", "", "", "torch_cpu.dll libpytorch_jni.so"),
    (TOOLS, "Google Play services", "com.google.android.gms", "", "", ""),
    (TOOLS, "Firebase", "com.google.firebase", "FirebaseCore", "FIRApp", ""),
    (TOOLS, "Huawei Mobile Services", "com.huawei.hms com.huawei.agconnect", "", "", ""),
    (TOOLS, "RxJava", "io.reactivex rx.internal", "RxSwift", "", ""),
    (TOOLS, "Dagger / Hilt", "dagger", "", "", ""),
    (TOOLS, "Koin", "org.koin", "", "", ""),
    (TOOLS, "Guava", "com.google.common", "", "", ""),
    (TOOLS, "Apache Commons", "org.apache.commons", "", "", ""),
    (TOOLS, "Joda-Time", "org.joda.time", "", "", ""),
    (TOOLS, "PrettyTime", "org.ocpsoft.prettytime", "", "", ""),
    (TOOLS, "jsoup", "org.jsoup", "SwiftSoup", "", ""),
    (TOOLS, "commonmark", "org.commonmark", "", "", ""),
    (TOOLS, "Okio", "okio", "", "", ""),
    (TOOLS, "SLF4J / Logback", "org.slf4j ch.qos.logback", "", "", ""),
    (TOOLS, "Timber", "timber.log", "", "", ""),
    (TOOLS, "Android-State", "com.evernote.android.state com.livefront.bridge", "", "", ""),
    (TOOLS, "LeakCanary", "leakcanary", "", "", ""),
)
_BY_PACKAGE: Dict[str, int] = {p: i for i, row in enumerate(_TABLE) for p in row[2].split()}
_BY_FRAMEWORK: Dict[str, int] = {n: i for i, row in enumerate(_TABLE) for n in row[3].split()}
_BY_OBJC: Dict[str, int] = {n: i for i, row in enumerate(_TABLE) for n in row[4].split()}
_BY_FILE = [(re.compile(n if "\\" in n else re.escape(n), re.IGNORECASE), i)
            for i, row in enumerate(_TABLE) for n in row[5].split()]
_ROW = {row[1]: i for i, row in enumerate(_TABLE)}

# Text that statically linked libraries leave behind; group 1 is the version.
_TEXT = (
    ("OpenSSL", CRYPTO, r"\AOpenSSL (\d+\.\d+\.\d+[a-z]*) "),
    ("BoringSSL", CRYPTO, r"\ABoringSSL\Z"),
    ("mbed TLS", CRYPTO, r"\A[Mm]bed TLS (\d+\.\d+\.\d+)"),
    ("zlib", DATA, r"\A (?:deflate|inflate) (\d+\.\d+[\w.\-]*) Copyright"),
    ("SQLite", DATA, r"\A(\d{4}-\d\d-\d\d) \d\d:\d\d:\d\d [0-9a-f]{40,64}\Z"),
    ("libcurl", NET, r"\blibcurl/(\d+\.\d+\.\d+)"),
    ("libpng", MEDIA, r"\blibpng version (\d+\.\d+\.\d+)"),
    ("libjpeg-turbo", MEDIA, r"\blibjpeg-turbo version (\d+\.\d+\.\d+)"),
    ("FFmpeg", MEDIA, r"\ALavc(\d+\.\d+\.\d+)"),
    ("Qt", FRAMEWORK, r"\AQt (\d+\.\d+\.\d+) \("),
    ("Lua", LANGUAGE, r"\bLua (5\.\d+(?:\.\d+)?)  Copyright"),
    ("Go", LANGUAGE, r"\Ago(1\.\d+(?:\.\d+)?)\Z"),
    ("Rust", LANGUAGE, r"\brustc/[0-9a-f]{40}[/\\]"),
)
_TEXT_RE = tuple((name, category, re.compile(pattern)) for name, category, pattern in _TEXT)
# Cheap test first: a large binary has hundreds of thousands of strings.
_TEXT_HINT = re.compile("|".join("(?:%s)" % pattern for _n, _c, pattern in _TEXT))
_PLATFORM = ("android", "java", "javax", "dalvik", "sun", "kotlin", "kotlinx", "_COROUTINE")
_BUNDLE_RE = re.compile(r"([^/]+?)_[^/]+\.bundle/\Z|([^/]+)\.framework/\Z")


@dataclass
class Library:
    category: str
    name: str
    version: str = ""
    evidence: Tuple[str, ...] = ()

    @property
    def value(self) -> str:
        return "%s: %s" % (self.category, self.name)

    @property
    def detail(self) -> str:
        return "; ".join((("version " + self.version,) if self.version else ()) + self.evidence)


@dataclass
class Collector:
    """Fed while the members of a file are read, so nothing is parsed twice."""
    classes: Set[str] = field(default_factory=set)
    packages: Tuple[str, ...] = ()  # the app's own
    _found: Dict[Tuple[str, str], Tuple[Set[str], Set[str]]] = field(default_factory=dict)
    _declared: Dict[str, str] = field(default_factory=dict)

    def _add(self, category: str, name: str, evidence: str, version: str = "") -> None:
        seen, versions = self._found.setdefault((category, name), (set(), set()))
        seen.add(evidence)
        if version:
            versions.add(version)

    def _row(self, index: int, evidence: str, version: str = "") -> None:
        self._add(_TABLE[index][0], _TABLE[index][1], evidence, version)

    def add_file(self, name: str) -> None:
        """A native library packaged with the app, or one that a binary links to."""
        parts = name.replace("\\", "/").split("/")
        base = parts[-1]
        for part in parts:
            if part.endswith(".framework") and part[:-10] in _BY_FRAMEWORK:
                self._row(_BY_FRAMEWORK[part[:-10]], part)
        for pattern, index in _BY_FILE:
            if pattern.fullmatch(base):
                self._row(index, base)

    def add_strings(self, items: Iterable[Tuple[str, str]], member: str = "") -> None:
        """(section, text) pairs of a native file."""
        where = " in " + member.rsplit("/", 1)[-1] if member else ""
        for section, text in items:
            if text in _BY_OBJC and section.endswith("__objc_classname"):
                self._row(_BY_OBJC[text], "class %s%s" % (text, where))
            if _TEXT_HINT.search(text):
                for name, category, pattern in _TEXT_RE:
                    found = pattern.search(text)
                    if found:
                        if name in _ROW:
                            category = _TABLE[_ROW[name]][0]
                        self._add(category, name, "text%s" % (where or " in the file"),
                                  ("source of " if name == "SQLite" else "") + found.group(1) if pattern.groups else "")

    def add_symbols(self, names: Iterable[str], member: str = "") -> None:
        where = " in " + member.rsplit("/", 1)[-1] if member else ""
        for name in names:
            marker = name.rpartition("_OBJC_CLASS_$_")
            if marker[1] and marker[2] in _BY_OBJC:
                self._row(_BY_OBJC[marker[2]], "class %s%s" % (marker[2], where))

    def _declare(self, name: object, version: object) -> None:
        if isinstance(name, str) and isinstance(version, str) and 0 < len(name) < 200:
            version = version.strip()
            self._declared[name] = version if VERSION_RE.match(version) else ""

    def add_package(self, data: bytes) -> List[str]:
        """Version files that build tools leave in the archive. Returns the unreadable ones."""
        unread = []
        with zipfile.ZipFile(BytesIO(data)) as archive:
            for item in archive.infolist():
                name = item.filename
                folder = _BUNDLE_RE.search("/".join(name.split("/")[:-1]) + "/")
                if folder and name.startswith("Payload/"):
                    base = folder.group(1) or folder.group(2)
                    if base in _BY_FRAMEWORK:
                        self._row(_BY_FRAMEWORK[base], folder.group(0).rstrip("/"))
                    else:
                        self._add(OTHER, base, folder.group(0).rstrip("/"))
                version_file = name.startswith("META-INF/") and name.endswith(".version") and name.count("/") == 1
                properties = name.endswith(".properties") and (
                    "/" not in name or (name.startswith("META-INF/maven/") and name.endswith("/pom.properties")))
                about = name.rsplit("/", 1)[-1] == "aboutlibraries.json"
                if not (version_file or properties or about):
                    continue
                try:
                    if item.file_size > MAX_METADATA_BYTES:
                        raise ValueError("too large")
                    text = archive.read(item).decode("utf-8", "replace")
                    if version_file:
                        self._declare(name[9:-8].replace("_", ":", 1), text)
                    elif about:
                        for entry in json.loads(text)["libraries"]:
                            self._declare(entry.get("uniqueId"), entry.get("artifactVersion") or "")
                    else:
                        pairs = dict(line.strip().split("=", 1) for line in text.splitlines()
                                     if "=" in line and not line.startswith("#"))
                        label = (pairs["groupId"] + ":" + pairs["artifactId"] if "artifactId" in pairs and "groupId" in pairs
                                 else pairs.get("client"))
                        if label and "version" in pairs:
                            self._declare(label, pairs["version"])
                except Exception:  # noqa: BLE001 - untrusted metadata of any shape
                    unread.append(name)
        return unread

    @property
    def renamed(self) -> bool:
        """Most class names are one or two letters: a shrinker replaced them."""
        short = sum(1 for name in self.classes if len(name.rpartition(".")[2].partition("$")[0]) <= 2)
        return len(self.classes) >= MIN_CLASSES_FOR_SHAPE and short * 3 > len(self.classes)

    def result(self) -> List[Library]:
        counts: Dict[int, Counter] = {}
        other: Counter = Counter()
        own = tuple(".".join(name.split(".")[:2]) for name in self.packages if name)
        for name in self.classes:
            parts = name.split(".")
            for size in range(len(parts) - 1, 0, -1):
                package = ".".join(parts[:size])
                if package in _BY_PACKAGE:
                    counts.setdefault(_BY_PACKAGE[package], Counter())[package] += 1
                    break
            else:
                root = ".".join(parts[:3 if parts[:2] == ["com", "google"] else 2])
                if len(parts) > 2 and parts[0] not in _PLATFORM and root not in own and all(len(p) > 1 for p in parts[:2]):
                    other[root] += 1
        for index, packages in counts.items():
            for package, count in packages.items():
                self._row(index, "%s (%d class%s)" % (package, count, "" if count == 1 else "es"))
        for root, count in other.items():
            if count >= MIN_OTHER_CLASSES:
                self._add(OTHER, root, "%d classes" % count)
        out = [Library(category, name, ", ".join(sorted(versions)), tuple(sorted(seen)))
               for (category, name), (seen, versions) in self._found.items()]
        out += [Library(DECLARED, name, version, ("listed in the package",)) for name, version in self._declared.items()]
        order = {category: i for i, category in enumerate(dict.fromkeys(row[0] for row in _TABLE))}
        order.update({OTHER: 98, DECLARED: 99})
        return sorted(out, key=lambda item: (order[item.category], item.name.lower(), item.name))
