package com.cfdata.web;

import android.annotation.SuppressLint;
import android.app.Activity;
import android.content.ActivityNotFoundException;
import android.content.Intent;
import android.content.SharedPreferences;
import android.content.res.Configuration;
import android.graphics.Bitmap;
import android.graphics.Color;
import android.graphics.Typeface;
import android.graphics.drawable.GradientDrawable;
import android.net.Uri;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.util.Base64;
import android.view.Gravity;
import android.view.View;
import android.view.ViewGroup;
import android.view.WindowManager;
import android.webkit.JavascriptInterface;
import android.webkit.RenderProcessGoneDetail;
import android.webkit.ValueCallback;
import android.webkit.WebChromeClient;
import android.webkit.WebResourceRequest;
import android.webkit.WebSettings;
import android.webkit.WebView;
import android.webkit.WebViewClient;
import android.widget.FrameLayout;
import android.widget.ImageView;
import android.widget.LinearLayout;
import android.widget.ProgressBar;
import android.widget.TextView;
import android.widget.Toast;

import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.HttpURLConnection;
import java.net.URL;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.RejectedExecutionException;
import java.util.concurrent.TimeUnit;

/**
 * Android 单 Activity 的 WebView 壳。
 *
 * <p>启动流程：从 {@code nativeLibraryDir} 取得内置后端 {@code libcfdata.so}（实为
 * Go 交叉编译出的可执行 ELF），以 {@code -addr 127.0.0.1:13335} 与
 * {@code -config <filesDir>/cfdata-config.json} 启动子进程，轮询本机端口就绪后加载
 * WebView；应用退出时销毁后端进程。</p>
 *
 * <p>启动遮罩：加载完页面后不立即隐藏，等前端 connection.connected && config.loaded
 * 派发 {@code cfdata:ready} 或设置 dataset 标记后经 {@code CFDataAndroid.onAppReady}
 * 收起；约 10 秒未就绪则兜底收起，避免永久遮挡。</p>
 *
 * <p>导出/下载：v2 前端通过 {@code Blob} + {@code <a download>} 触发下载，WebView
 * 原生不会自动保存 Blob。页面加载后注入脚本按 256 KiB 分片，用
 * {@code FileReader.readAsArrayBuffer(blob.slice(...))} 异步读取并转 Base64，经
 * {@code CFDataAndroid} 桥写入应用缓存临时文件，再流式复制到系统保存界面选择的目标。</p>
 */
public class MainActivity extends Activity {
    // 后端默认监听端口，仅绑定回环地址，与前端同源，避免额外网络暴露。
    private static final int PORT = 13335;
    private static final String BACKEND_LIBRARY = "libcfdata.so";
    private static final int REQUEST_CREATE_DOCUMENT = 1001;
    private static final int REQUEST_FILE_CHOOSER = 1002;
    // 单块原始字节数（256 KiB），分片读取 Blob 后转 Base64 发送，避免整块 dataURL。
    private static final int EXPORT_CHUNK_SIZE = 256 * 1024;
    // 单次导出的磁盘/内存上限，超过即取消，防止 OOM 或写满缓存目录。
    private static final long MAX_EXPORT_BYTES = 64L * 1024 * 1024;
    // Java 侧原生启动遮罩兜底延迟：即使 onPageFinished 未触发或注入脚本失败也不永久遮挡。
    private static final long READY_FALLBACK_DELAY_MS = 12_000L;
    // 原生壳背景与前端 --cf-bg/--cf-surface 令牌保持一致，减少加载间隙色差。
    private static final int COLOR_BG_LIGHT = Color.rgb(244, 246, 252);
    private static final int COLOR_BG_DARK = Color.rgb(11, 16, 32);
    private static final int COLOR_CARD_LIGHT = Color.WHITE;
    private static final int COLOR_CARD_DARK = Color.rgb(20, 27, 48);
    // 原生壳主题模式持久化：由前端 theme store 经 CFDataAndroid.setThemeMode 写入，
    // 启动与系统配置变化时据此解析实际深浅色（强制跨启动保持，auto 跟随系统）。
    // 合法值 light/dark/auto；缺失或非法值一律回退 auto。
    private static final String PREFS_NAME = "cfdata_native";
    private static final String PREF_THEME_MODE = "theme_mode";
    private static final String THEME_LIGHT = "light";
    private static final String THEME_DARK = "dark";
    private static final String THEME_AUTO = "auto";
    // 页面未声明 accept 时的兜底上传类型（非标扫描主要读取文本/CSV/二进制目标文件）。
    private static final String[] DEFAULT_UPLOAD_MIME_TYPES = new String[]{
            "text/plain",
            "text/csv",
            "text/comma-separated-values",
            "application/csv",
            "application/vnd.ms-excel",
            "application/octet-stream"
    };

    private final ExecutorService executor = Executors.newSingleThreadExecutor();
    private final Handler mainHandler = new Handler(Looper.getMainLooper());
    // 后端进程生命周期由 processLock 保护，启动线程与 onDestroy 通过 destroyed 协调。
    private final Object processLock = new Object();
    // 导出累积状态由 exportLock 保护（JS 桥线程写入，主线程启动/清理保存流程）。
    private final Object exportLock = new Object();

    private WebView webView;
    private FrameLayout rootView;
    private View loadingView;
    // 启动浮层卡片背景由主题刷新复用，避免运行中切换深浅色时样式滞后。
    private GradientDrawable loadingCardBackground;
    private TextView loadingTitle;
    private TextView loadingMessage;
    private ProgressBar loadingSpinner;
    // 记录当前是否处于启动失败界面，主题切换时保持高对比危险色标题。
    private boolean loadingError;
    // volatile：启动线程写入、onDestroy 读取，避免可见性问题。
    private volatile Process backendProcess;
    private boolean destroyed;
    private volatile boolean exportDialogPending;
    // 主线程缓存的当前可信主文档源前缀（如 http://127.0.0.1:13335），供 JS 桥轻量校验。
    private volatile String trustedBridgePrefix;
    private ValueCallback<Uri[]> filePathCallback;

    // 以下累积状态由 exportLock 保护。
    private boolean exportInProgress;
    private File exportTempFile;
    private FileOutputStream exportOutputStream;
    private long exportBytes;
    private String pendingExportName;
    private String pendingExportMime;

    // 以下为 UI 线程专用：系统保存对话框返回后交给后台线程复制并删除临时文件。
    private String pendingExportFileName;
    private File pendingExportTempFile;

    // Java 侧一次性兜底：到达延迟仍未被就绪/错误信号取消则隐藏启动遮罩。
    private final Runnable readyFallbackRunnable = () -> {
        synchronized (processLock) {
            if (destroyed) {
                return;
            }
        }
        hideLoadingView();
    };

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        rootView = new FrameLayout(this);
        webView = new WebView(this);
        rootView.addView(webView, new FrameLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.MATCH_PARENT));
        loadingView = createLoadingView();
        rootView.addView(loadingView, new FrameLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.MATCH_PARENT));
        setContentView(rootView, new ViewGroup.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.MATCH_PARENT));
        applySystemBarInsets(rootView);
        applyStatusBarTheme();
        configureWebView();
        // 启动时清理上次进程被杀遗留的导出临时文件（此时不存在进行中的导出）。
        executor.execute(this::cleanupStaleExportFiles);
        startBackend();
    }

    /**
     * 判断系统当前是否处于深色模式（原生 auto 解析与向 Web 同步系统偏好共用）。
     *
     * <p>只反映系统 uiMode，与原生壳持久化的应用主题模式无关；前端 auto 需要系统
     * 偏好时也走本语义（{@code cfdata:native-theme} 与 {@code AndroidBridge.isDarkMode}）。</p>
     */
    private boolean systemIsDarkMode() {
        int nightMode = getResources().getConfiguration().uiMode
                & Configuration.UI_MODE_NIGHT_MASK;
        return nightMode == Configuration.UI_MODE_NIGHT_YES;
    }

    /**
     * 解析主题模式参数：仅接受 light/dark/auto（trim 后），其余返回 null。
     *
     * <p>供 JS 桥参数校验（非法忽略）与持久化读取（非法回退 auto）共用，避免两处
     * 合法值口径漂移。</p>
     */
    private static String parseThemeMode(String raw) {
        if (raw == null) {
            return null;
        }
        String trimmed = raw.trim();
        if (THEME_LIGHT.equals(trimmed) || THEME_DARK.equals(trimmed)
                || THEME_AUTO.equals(trimmed)) {
            return trimmed;
        }
        return null;
    }

    /** 读取持久化的应用主题模式；缺失、非法或读取异常时回退 auto。 */
    private String storedThemeMode() {
        String raw;
        try {
            raw = getSharedPreferences(PREFS_NAME, MODE_PRIVATE)
                    .getString(PREF_THEME_MODE, THEME_AUTO);
        } catch (RuntimeException e) {
            return THEME_AUTO;
        }
        String parsed = parseThemeMode(raw);
        return parsed != null ? parsed : THEME_AUTO;
    }

    /**
     * 解析原生壳当前应使用的深浅色：light→浅色、dark→深色、auto/其它→跟随系统。
     *
     * <p>与 {@link #systemIsDarkMode()} 区分：后者只反映系统 uiMode，用于驱动前端 auto；
     * 原生壳实际配色以本方法为准，保证强制 light/dark 跨启动保持、不被系统变化覆盖。</p>
     */
    private boolean resolveDarkMode() {
        switch (storedThemeMode()) {
            case THEME_LIGHT:
                return false;
            case THEME_DARK:
                return true;
            default:
                return systemIsDarkMode();
        }
    }

    /**
     * 运行中系统深浅色切换回调。
     *
     * <p>Manifest 已声明 {@code uiMode} 为自行处理的配置变更，因此 Activity 不会
     * 重建、内置后端进程也不会重启；这里仅就地刷新原生壳颜色并通知 Web 主题同步。
     * 原生配色取 {@link #resolveDarkMode()}（强制模式保持强制色、auto 跟随系统），
     * 而向前端派发系统深浅色（{@link #systemIsDarkMode()}）以驱动 auto。</p>
     */
    @Override
    public void onConfigurationChanged(Configuration newConfig) {
        super.onConfigurationChanged(newConfig);
        applyResolvedNativeTheme();
        syncWebTheme(systemIsDarkMode());
    }

    /** 按当前解析后的应用主题模式应用状态栏/导航栏外观。 */
    private void applyStatusBarTheme() {
        setStatusBarAppearance(resolveDarkMode());
    }

    /**
     * 在 UI 线程按解析后的主题模式刷新原生壳全部配色。
     *
     * <p>覆盖状态栏/导航栏/根视图/WebView 背景与启动遮罩配色（含失败标题危险色）。
     * 切换主题模式与系统配置变化共用此入口；loadingView 尚未创建或已隐藏时由
     * {@link #applyLoadingTheme(boolean)} 的空值判断安全跳过。</p>
     */
    private void applyResolvedNativeTheme() {
        boolean dark = resolveDarkMode();
        setStatusBarAppearance(dark);
        applyLoadingTheme(dark);
    }

    /**
     * 设置状态栏、导航栏与根视图背景色。
     *
     * @param dark 为 true 时使用深色背景与浅色图标，否则使用浅色背景与深色图标。
     */
    private void setStatusBarAppearance(boolean dark) {
        int bgColor = dark ? COLOR_BG_DARK : COLOR_BG_LIGHT;
        getWindow().addFlags(WindowManager.LayoutParams.FLAG_DRAWS_SYSTEM_BAR_BACKGROUNDS);
        getWindow().setStatusBarColor(bgColor);
        getWindow().setNavigationBarColor(bgColor);
        rootView.setBackgroundColor(bgColor);
        // WebView 默认背景为白色，深色主题下加载/切换间隙会闪白；与原生壳保持同色。
        if (webView != null) {
            webView.setBackgroundColor(bgColor);
        }
        View decor = getWindow().getDecorView();
        int flags = decor.getSystemUiVisibility();
        // LIGHT_STATUS_BAR/LIGHT_NAVIGATION_BAR 表示“浅色背景 + 深色图标”
        // （导航栏 flag 自 API 26 起可用，minSdk 26，且 API 35 仍兼容）。
        int lightBars = View.SYSTEM_UI_FLAG_LIGHT_STATUS_BAR
                | View.SYSTEM_UI_FLAG_LIGHT_NAVIGATION_BAR;
        if (dark) {
            decor.setSystemUiVisibility(flags & ~lightBars);
        } else {
            decor.setSystemUiVisibility(flags | lightBars);
        }
    }

    /** 启动失败标题色：深色用亮红、浅色用深红，保证两种主题下高对比。 */
    private int loadingErrorTitleColor(boolean dark) {
        return dark ? Color.rgb(252, 165, 165) : Color.rgb(185, 28, 28);
    }

    /**
     * 按当前深浅色主题刷新启动浮层背景、卡片与文字颜色。
     *
     * @param dark 为 true 时使用深色配色，否则使用浅色配色
     */
    private void applyLoadingTheme(boolean dark) {
        int overlayColor = dark ? COLOR_BG_DARK : COLOR_BG_LIGHT;
        if (loadingView != null) {
            loadingView.setBackgroundColor(overlayColor);
        }
        if (loadingCardBackground != null) {
            loadingCardBackground.setColor(dark ? COLOR_CARD_DARK : COLOR_CARD_LIGHT);
            loadingCardBackground.setStroke(dp(1),
                    dark ? Color.argb(160, 42, 53, 84) : Color.argb(160, 219, 225, 239));
        }
        if (loadingTitle != null) {
            loadingTitle.setTextColor(loadingError
                    ? loadingErrorTitleColor(dark)
                    : (dark ? Color.rgb(233, 237, 249) : Color.rgb(26, 32, 56)));
        }
        if (loadingMessage != null) {
            loadingMessage.setTextColor(dark ? Color.rgb(154, 166, 194) : Color.rgb(91, 101, 128));
        }
    }

    /**
     * 把系统深浅色变化同步给已加载的网页。
     *
     * <p>参数必须是系统深色（{@link #systemIsDarkMode()}）而非解析后的应用主题色：
     * 该事件用于驱动前端 auto 跟随系统，前端收到后无论 auto 或强制 light/dark 都会
     * 重新 apply 并回写原生配色。部分 Android WebView 版本在 Activity 自行处理
     * uiMode 变更时不会重新求值 CSS/JS 的 {@code prefers-color-scheme} 媒体查询；
     * 这里以 {@code cfdata:native-theme} 事件作为唯一同步通道。页面尚未加载完成时
     * 调用无副作用，加载完成后 {@code onPageFinished} 会再补发一次当前系统主题。</p>
     */
    private void syncWebTheme(boolean dark) {
        WebView view = webView;
        if (view == null) {
            return;
        }
        String script = "(function(){var dark=" + (dark ? "true" : "false") + ";"
                + "try{window.dispatchEvent(new CustomEvent('cfdata:native-theme',{detail:{dark:dark}}));}catch(e){}"
                + "})();";
        view.evaluateJavascript(script, null);
    }

    /** 构造启动加载/错误提示浮层，第一次显示“正在启动本地服务…”。 */
    private View createLoadingView() {
        boolean dark = resolveDarkMode();
        FrameLayout overlay = new FrameLayout(this);
        overlay.setBackgroundColor(dark ? COLOR_BG_DARK : COLOR_BG_LIGHT);

        LinearLayout card = new LinearLayout(this);
        card.setOrientation(LinearLayout.VERTICAL);
        card.setGravity(Gravity.CENTER_HORIZONTAL);
        card.setPadding(dp(28), dp(30), dp(28), dp(28));
        card.setElevation(dp(8));

        GradientDrawable cardBackground = new GradientDrawable();
        loadingCardBackground = cardBackground;
        cardBackground.setColor(dark ? COLOR_CARD_DARK : COLOR_CARD_LIGHT);
        cardBackground.setCornerRadius(dp(22));
        cardBackground.setStroke(dp(1),
                dark ? Color.argb(160, 42, 53, 84) : Color.argb(160, 219, 225, 239));
        card.setBackground(cardBackground);

        ImageView logo = new ImageView(this);
        logo.setImageResource(getApplicationInfo().icon);
        logo.setAdjustViewBounds(true);
        logo.setScaleType(ImageView.ScaleType.FIT_CENTER);
        // 图标是纯装饰但读屏会遍历，补一个可读描述而非暴露空节点。
        logo.setContentDescription("CFData-WEB 图标");
        LinearLayout.LayoutParams logoParams = new LinearLayout.LayoutParams(dp(64), dp(64));
        card.addView(logo, logoParams);

        loadingTitle = new TextView(this);
        loadingTitle.setText("CFData-WEB");
        loadingTitle.setTextColor(dark ? Color.rgb(233, 237, 249) : Color.rgb(26, 32, 56));
        loadingTitle.setTextSize(24);
        loadingTitle.setTypeface(Typeface.DEFAULT_BOLD);
        loadingTitle.setGravity(Gravity.CENTER);
        LinearLayout.LayoutParams titleParams = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.WRAP_CONTENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        titleParams.topMargin = dp(18);
        card.addView(loadingTitle, titleParams);

        loadingMessage = new TextView(this);
        loadingMessage.setText("正在启动本地服务...");
        loadingMessage.setTextColor(dark ? Color.rgb(154, 166, 194) : Color.rgb(91, 101, 128));
        loadingMessage.setTextSize(14);
        loadingMessage.setGravity(Gravity.CENTER);
        // 状态文案随时变化，设为 polite live region，读屏可感知更新。
        loadingMessage.setAccessibilityLiveRegion(View.ACCESSIBILITY_LIVE_REGION_POLITE);
        LinearLayout.LayoutParams messageParams = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.WRAP_CONTENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        messageParams.topMargin = dp(8);
        card.addView(loadingMessage, messageParams);

        loadingSpinner = new ProgressBar(this);
        loadingSpinner.setIndeterminate(true);
        LinearLayout.LayoutParams spinnerParams = new LinearLayout.LayoutParams(dp(36), dp(36));
        spinnerParams.topMargin = dp(22);
        card.addView(loadingSpinner, spinnerParams);

        FrameLayout.LayoutParams cardParams = new FrameLayout.LayoutParams(
                Math.min(dp(320), getResources().getDisplayMetrics().widthPixels - dp(48)),
                ViewGroup.LayoutParams.WRAP_CONTENT, Gravity.CENTER);
        overlay.addView(card, cardParams);
        return overlay;
    }

    /** 让根视图为状态栏/导航栏预留 inset，避免内容被系统栏遮挡。 */
    private void applySystemBarInsets(View view) {
        view.setOnApplyWindowInsetsListener((v, insets) -> {
            v.setPadding(0, insets.getSystemWindowInsetTop(), 0,
                    insets.getSystemWindowInsetBottom());
            return insets;
        });
        view.requestApplyInsets();
    }

    /** 配置 WebView：启用 JS/DOM 存储、同源访问、文件选择器与下载处理。 */
    private void configureWebView() {
        configureWebViewSettings();
        installWebViewClient();
        installDownloadListener();
        installWebChromeClient();
    }

    /** 应用 WebView 安全相关设置并注册 Android JS 桥。 */
    @SuppressLint({"SetJavaScriptEnabled", "AddJavascriptInterface"})
    private void configureWebViewSettings() {
        WebSettings settings = webView.getSettings();
        settings.setJavaScriptEnabled(true);
        settings.setDomStorageEnabled(true);
        // 仅加载 loopback HTTP 页面，禁用 file:// 访问以缩小攻击面。
        settings.setAllowFileAccess(false);
        // 文件选择器返回 content:// URI，WebView 读取上传内容需要内容访问；保持最小必需。
        settings.setAllowContentAccess(true);
        // 仅访问本机明文 HTTP 后端，需显式允许混合内容。
        settings.setMixedContentMode(WebSettings.MIXED_CONTENT_ALWAYS_ALLOW);
        webView.addJavascriptInterface(new AndroidBridge(), "CFDataAndroid");
    }

    /** 安装主文档导航/生命周期回调：外链拦截、可信源刷新与渲染进程崩溃恢复。 */
    private void installWebViewClient() {
        webView.setWebViewClient(new WebViewClient() {
            @Override
            public boolean shouldOverrideUrlLoading(WebView view, WebResourceRequest request) {
                Uri uri = request.getUrl();
                if (uri == null) {
                    return true;
                }
                // 仅精确匹配后端源（回环主机 + 固定端口 13335）才留在 WebView。
                if (backendOriginPrefix(uri) != null) {
                    return false;
                }
                String scheme = uri.getScheme();
                if ("http".equals(scheme) || "https".equals(scheme)) {
                    openExternal(uri);
                }
                // 其他回环端口/外链走外部（http(s)）或拦截；intent:/file: 等一律不加载。
                return true;
            }

            @Override
            public void onPageStarted(WebView view, String url, Bitmap favicon) {
                super.onPageStarted(view, url, favicon);
                // 页面开始加载时刷新可信源前缀，并清理可能残留的导出临时状态。
                updateTrustedBridgePrefix(url);
                resetExportState();
            }

            @Override
            public void onPageFinished(WebView view, String url) {
                super.onPageFinished(view, url);
                updateTrustedBridgePrefix(url);
                // 下载桥与“前端真正就绪”桥都注入；遮罩由前端就绪信号收起。
                installDownloadBridge();
                installAppReadyBridge();
                syncWebTheme(systemIsDarkMode());
            }

            @Override
            public boolean onRenderProcessGone(WebView view, RenderProcessGoneDetail detail) {
                // 渲染进程崩溃后该 WebView 实例已不可复用，必须移除并销毁，避免后续
                // loadUrl/JS 桥调用崩溃；返回 true 表示由应用接管而非系统杀进程。
                trustedBridgePrefix = null;
                resetExportState();
                cancelReadyFallback();
                if (view != null) {
                    if (rootView != null) {
                        rootView.removeView(view);
                    }
                    view.destroy();
                }
                if (webView == view) {
                    webView = null;
                }
                Toast.makeText(MainActivity.this,
                        "页面渲染进程已退出，请重新打开应用重试",
                        Toast.LENGTH_LONG).show();
                return true;
            }
        });
    }

    /** 安装普通 http(s) 下载链接兜底监听（v2 主要走 Blob + <a download>）。 */
    private void installDownloadListener() {
        // v2 主要走 Blob + <a download>（由注入脚本接管）；这里兜底处理普通
        // http(s) 下载链接，避免点击后无响应。
        webView.setDownloadListener((url, userAgent, contentDisposition, mimetype,
                                     contentLength) -> {
            if (url == null) {
                return;
            }
            if (url.startsWith("http://") || url.startsWith("https://")) {
                openExternal(Uri.parse(url));
            } else {
                Toast.makeText(MainActivity.this, "不支持直接下载该链接",
                        Toast.LENGTH_SHORT).show();
            }
        });
    }

    /** 安装文件选择回调：尊重页面 accept 类型，无可用选择器时安全回调失败。 */
    private void installWebChromeClient() {
        webView.setWebChromeClient(new WebChromeClient() {
            @Override
            public boolean onShowFileChooser(WebView view, ValueCallback<Uri[]> callback,
                                             FileChooserParams params) {
                if (filePathCallback != null) {
                    filePathCallback.onReceiveValue(null);
                }
                filePathCallback = callback;
                // 尊重页面 accept 类型；仅在页面未声明时回退到宽泛列表。
                Intent intent = params.createIntent();
                String[] acceptTypes = params.getAcceptTypes();
                boolean noAccept = acceptTypes == null || acceptTypes.length == 0
                        || (acceptTypes.length == 1 && acceptTypes[0].trim().isEmpty());
                if (noAccept) {
                    intent.setType("*/*");
                    intent.putExtra(Intent.EXTRA_MIME_TYPES, DEFAULT_UPLOAD_MIME_TYPES);
                }
                try {
                    startActivityForResult(intent, REQUEST_FILE_CHOOSER);
                } catch (ActivityNotFoundException e) {
                    // 回调置空，避免页面 file input 一直等待选择结果而悬挂。
                    callback.onReceiveValue(null);
                    filePathCallback = null;
                    Toast.makeText(MainActivity.this, "没有可用的文件选择器",
                            Toast.LENGTH_LONG).show();
                    return false;
                }
                return true;
            }
        });
    }

    /** 是否为可留在 WebView 内加载的回环主机。 */
    private boolean isLoopbackHost(String host) {
        return "127.0.0.1".equals(host) || "localhost".equals(host)
                || "::1".equals(host) || "[::1]".equals(host);
    }

    /**
     * 返回 URL 属于后端精确源时的源前缀（scheme://host:13335），否则返回 null。
     *
     * <p>要求回环主机且端口为 {@link #PORT}，排除其它回环端口被误当作本机后端。</p>
     */
    private String backendOriginPrefix(Uri uri) {
        if (uri == null) {
            return null;
        }
        String scheme = uri.getScheme();
        if (!("http".equals(scheme) || "https".equals(scheme))) {
            return null;
        }
        if (!isLoopbackHost(uri.getHost()) || uri.getPort() != PORT) {
            return null;
        }
        return scheme + "://" + uri.getHost() + ":" + uri.getPort();
    }

    /** 主线程缓存当前可信主文档源前缀，供 JS 桥后续轻量校验。 */
    private void updateTrustedBridgePrefix(String url) {
        trustedBridgePrefix = url == null ? null : backendOriginPrefix(Uri.parse(url));
    }

    /** 桥调用轻量来源校验：仅当主线程缓存到可信后端源前缀时放行。 */
    private boolean isBridgeTrusted() {
        return trustedBridgePrefix != null;
    }

    /**
     * 把 URL 交给外部应用打开。
     *
     * @param uri 目标 URI；无匹配应用时 Toast 提示而不崩溃
     */
    private void openExternal(Uri uri) {
        try {
            startActivity(new Intent(Intent.ACTION_VIEW, uri));
        } catch (ActivityNotFoundException e) {
            Toast.makeText(this, "没有可处理该链接的应用", Toast.LENGTH_LONG).show();
        }
    }

    /**
     * 启动内置后端并等待端口就绪，随后加载 WebView。
     *
     * <p>配置路径、工作目录、{@code HOME}/{@code TMPDIR} 均指向应用私有目录
     * {@code filesDir}，因为 APK 的 nativeLibraryDir 可能只读。</p>
     */
    private void startBackend() {
        executor.execute(() -> {
            Process started = null;
            try {
                setLoadingMessage("正在准备本地服务...");
                File backend = prepareBackendBinary();
                File filesDir = getFilesDir();
                File configFile = new File(filesDir, "cfdata-config.json");

                ProcessBuilder builder = new ProcessBuilder(
                        backend.getAbsolutePath(),
                        "-addr", "127.0.0.1:" + PORT,
                        "-config", configFile.getAbsolutePath()
                );
                builder.directory(filesDir);
                // 后端可能使用 HOME/TMPDIR 解析缓存与临时文件，统一指向可写目录。
                builder.environment().put("HOME", filesDir.getAbsolutePath());
                builder.environment().put("TMPDIR", filesDir.getAbsolutePath());
                builder.redirectErrorStream(true);
                started = builder.start();

                synchronized (processLock) {
                    // 与 onDestroy 协调：若应用已退出，绝不留下孤儿进程占用端口。
                    if (destroyed) {
                        started.destroy();
                        throw new IllegalStateException("应用已退出，停止启动后端");
                    }
                    backendProcess = started;
                }

                setLoadingMessage("正在连接本地服务...");
                waitForBackend();
                mainHandler.post(() -> {
                    boolean gone;
                    synchronized (processLock) {
                        gone = destroyed;
                    }
                    WebView view = webView;
                    if (gone || view == null) {
                        return;
                    }
                    // 加载前挂起 Java 侧兜底，防止 onPageFinished/就绪桥异常时遮罩永存。
                    scheduleReadyFallback();
                    setLoadingMessage("正在加载界面...");
                    view.loadUrl("http://127.0.0.1:" + PORT);
                });
            } catch (Exception e) {
                if (started != null) {
                    started.destroy();
                    synchronized (processLock) {
                        if (backendProcess == started) {
                            backendProcess = null;
                        }
                    }
                }
                boolean cancelled;
                synchronized (processLock) {
                    cancelled = destroyed;
                }
                if (!cancelled) {
                    mainHandler.post(() -> showStartupError("启动失败",
                            "本地服务启动失败，请关闭后重新打开应用重试\n" + e.getMessage()));
                }
            }
        });
    }

    /** 线程安全地更新启动浮层文案，并让读屏感知变化。 */
    private void setLoadingMessage(String message) {
        mainHandler.post(() -> {
            if (loadingMessage != null) {
                loadingMessage.setText(message);
                loadingMessage.announceForAccessibility(message);
            }
        });
    }

    /** 挂起一次性 Java 侧启动遮罩兜底；重复调用会先移除旧回调。 */
    private void scheduleReadyFallback() {
        mainHandler.removeCallbacks(readyFallbackRunnable);
        mainHandler.postDelayed(readyFallbackRunnable, READY_FALLBACK_DELAY_MS);
    }

    /** 取消启动遮罩兜底（收到就绪、出错或销毁时调用）。 */
    private void cancelReadyFallback() {
        mainHandler.removeCallbacks(readyFallbackRunnable);
    }

    /** 淡出并移除启动浮层。 */
    private void hideLoadingView() {
        View view = loadingView;
        if (view != null) {
            view.animate().alpha(0f).setDuration(180)
                    .withEndAction(() -> view.setVisibility(View.GONE)).start();
        }
    }

    /**
     * 清理 cacheDir 中上次进程被杀遗留的导出临时文件。
     *
     * <p>仅在启动阶段调用（此时不存在进行中的导出），匹配
     * {@code cfdata-export-*.tmp}，避免误删其他缓存文件。</p>
     */
    private void cleanupStaleExportFiles() {
        File cacheDir = getCacheDir();
        File[] files = cacheDir == null ? null : cacheDir.listFiles();
        if (files == null) {
            return;
        }
        for (File file : files) {
            String name = file.getName();
            if (file.isFile() && name.startsWith("cfdata-export-")
                    && name.endsWith(".tmp")) {
                deleteQuietly(file);
            }
        }
    }

    /**
     * 显示启动失败界面，并关闭加载进度。
     *
     * @param title 错误标题
     * @param message 错误详情（不得包含敏感信息）
     */
    private void showStartupError(String title, String message) {
        // 已进入错误界面，取消兜底，避免稍后重复隐藏/覆盖错误提示。
        cancelReadyFallback();
        if (loadingView != null) {
            loadingView.setVisibility(View.VISIBLE);
            loadingView.setAlpha(1f);
        }
        loadingError = true;
        if (loadingTitle != null) {
            loadingTitle.setText(title);
            loadingTitle.setTextColor(loadingErrorTitleColor(resolveDarkMode()));
        }
        if (loadingMessage != null) {
            loadingMessage.setText(message);
            loadingMessage.announceForAccessibility(message);
        }
        if (loadingSpinner != null) {
            loadingSpinner.setVisibility(View.GONE);
        }
        Toast.makeText(this, title + ": " + message, Toast.LENGTH_LONG).show();
    }

    /**
     * 定位内置后端可执行文件。
     *
     * @return {@code nativeLibraryDir/libcfdata.so}
     * @throws IOException 文件不存在时抛出，触发启动失败界面。
     */
    private File prepareBackendBinary() throws IOException {
        File nativeBackend = new File(getApplicationInfo().nativeLibraryDir, BACKEND_LIBRARY);
        if (nativeBackend.isFile()) {
            return nativeBackend;
        }
        throw new IOException("未找到内置后端: " + nativeBackend.getAbsolutePath());
    }

    /**
     * 轮询本机后端直到就绪，最长等待 15 秒。
     *
     * @throws InterruptedException 线程被中断时向上抛出
     * @throws IllegalStateException 超过 15 秒仍未就绪
     */
    private void waitForBackend() throws InterruptedException {
        long deadline = System.currentTimeMillis() + 15000;
        while (System.currentTimeMillis() < deadline) {
            if (isBackendReady()) {
                return;
            }
            Thread.sleep(300);
        }
        throw new IllegalStateException("本地服务启动超时");
    }

    /**
     * 探测后端是否已可提供静态资源。
     *
     * <p>v2 静态站点提供 {@code /favicon.svg}（v1 使用 {@code /favicon.png}）；
     * 该路径已豁免认证，适合作为就绪探针。</p>
     *
     * @return 响应状态码 &lt; 500 视为就绪
     */
    private boolean isBackendReady() {
        HttpURLConnection connection = null;
        try {
            URL url = new URL("http://127.0.0.1:" + PORT + "/favicon.svg");
            connection = (HttpURLConnection) url.openConnection();
            connection.setConnectTimeout(500);
            connection.setReadTimeout(500);
            return connection.getResponseCode() < 500;
        } catch (IOException ignored) {
            return false;
        } finally {
            if (connection != null) {
                connection.disconnect();
            }
        }
    }

    /**
     * 注入 JS：拦截 v2 前端的 Blob + {@code <a download>} 下载并转交系统保存。
     *
     * <p>实现要点：重写 {@code URL.createObjectURL} 记录 Blob 映射，重写页面内的
     * {@code HTMLAnchorElement.prototype.click}。命中带 {@code download} 的 Blob 链接时，
     * 按 {@link #EXPORT_CHUNK_SIZE} 分片 {@code blob.slice(off, end)}，用
     * {@code FileReader.readAsArrayBuffer} 异步读取后转 Base64 调用
     * {@code CFDataAndroid} 桥；总大小超过 {@link #MAX_EXPORT_BYTES} 直接取消。
     * 任一步失败调用 {@code abortSaveFile} 并提示，成功完成才调用 {@code finishSaveFile}。
     * 非 Blob 链接保持原生行为。</p>
     */
    private void installDownloadBridge() {
        String script = "(function(){"
                + "if(window.__cfdataAndroidExportBridge)return;"
                + "window.__cfdataAndroidExportBridge=true;"
                + "if(!window.CFDataAndroid)return;"
                + "var blobs=new Map();"
                + "var origCreate=URL.createObjectURL;"
                + "var origRevoke=URL.revokeObjectURL;"
                + "var origClick=HTMLAnchorElement.prototype.click;"
                + "function toast(msg){try{window.CFDataAndroid.showToast(msg);}catch(e){}}"
                + "URL.createObjectURL=function(blob){"
                + "var url=origCreate.call(URL,blob);"
                + "try{blobs.set(url,blob);}catch(e){}"
                + "return url;"
                + "};"
                + "URL.revokeObjectURL=function(url){"
                + "try{setTimeout(function(){blobs.delete(url);},5000);}catch(e){}"
                + "return origRevoke.call(URL,url);"
                + "};"
                + "function toBase64(buf){"
                + "var bytes=new Uint8Array(buf);"
                + "var binary='';"
                + "var step=0x8000;"
                + "for(var i=0;i<bytes.length;i+=step){"
                + "binary+=String.fromCharCode.apply(null,bytes.subarray(i,i+step));"
                + "}"
                + "return btoa(binary);"
                + "}"
                + "function saveBlob(blob,name){"
                + "if(!blob){return;}"
                + "if(blob.size>" + MAX_EXPORT_BYTES + "){"
                + "toast('导出内容过大（超过 64 MiB），已取消');return;"
                + "}"
                + "if(!window.CFDataAndroid.beginSaveFile(name,blob.type||'')){return;}"
                + "var off=0;"
                + "function fail(msg){"
                + "try{window.CFDataAndroid.abortSaveFile();}catch(e){}"
                + "toast(msg);"
                + "}"
                + "function next(){"
                + "if(off>=blob.size){"
                + "try{window.CFDataAndroid.finishSaveFile();}catch(e){fail('导出失败');}"
                + "return;"
                + "}"
                + "var end=Math.min(off+" + EXPORT_CHUNK_SIZE + ",blob.size);"
                + "var reader=new FileReader();"
                + "reader.onload=function(){"
                + "try{"
                + "var b64=toBase64(reader.result);"
                + "if(!window.CFDataAndroid.appendFileChunk(b64)){"
                + "fail('导出失败（写入中断）');return;"
                + "}"
                + "off=end;"
                + "next();"
                + "}catch(e){fail('导出失败');}"
                + "};"
                + "reader.onerror=function(){fail('读取导出内容失败');};"
                + "reader.readAsArrayBuffer(blob.slice(off,end));"
                + "}"
                + "try{next();}catch(e){fail('导出失败');}"
                + "}"
                + "HTMLAnchorElement.prototype.click=function(){"
                + "try{"
                + "var hasDownload=this.hasAttribute&&this.hasAttribute('download');"
                + "var name=this.getAttribute('download')||'cfdata-results.txt';"
                + "var href=this.href||'';"
                + "var blob=blobs.get(href)||blobs.get(this.getAttribute('href')||'');"
                + "if(hasDownload&&blob){saveBlob(blob,name);return;}"
                + "}catch(e){}"
                + "return origClick.apply(this,arguments);"
                + "};"
                + "})();";
        WebView view = webView;
        if (view == null) {
            return;
        }
        view.evaluateJavascript(script, null);
    }

    /**
     * 注入 JS：监听前端就绪信号并调用 {@code CFDataAndroid.onAppReady()}。
     *
     * <p>优先级：dataset 已为 true 立即通知；否则监听 {@code cfdata:ready} 事件，
     * 同时每 250ms 轮询 dataset，约 10 秒超时兜底通知，避免遮罩永久遮挡。
     * 主题事件补发由 {@code onPageFinished} 单独调用 {@code syncWebTheme} 完成。</p>
     */
    private void installAppReadyBridge() {
        String script = "(function(){"
                + "if(window.__cfdataAndroidReadyBridge)return;"
                + "window.__cfdataAndroidReadyBridge=true;"
                + "if(!window.CFDataAndroid||!window.CFDataAndroid.onAppReady)return;"
                + "var fired=false;"
                + "function notify(){"
                + "if(fired)return;"
                + "fired=true;"
                + "try{window.CFDataAndroid.onAppReady();}catch(e){}"
                + "}"
                + "if(document.documentElement.dataset.cfdataReady==='true'){notify();return;}"
                + "function onReady(){notify();}"
                + "window.addEventListener('cfdata:ready',onReady);"
                + "var started=Date.now();"
                + "var timer=setInterval(function(){"
                + "if(document.documentElement.dataset.cfdataReady==='true'){notify();}"
                + "else if(Date.now()-started>=10000){notify();}"
                + "if(fired){"
                + "try{clearInterval(timer);}catch(e){}"
                + "window.removeEventListener('cfdata:ready',onReady);"
                + "}"
                + "},250);"
                + "})();";
        WebView view = webView;
        if (view == null) {
            return;
        }
        view.evaluateJavascript(script, null);
    }

    /** 文件名净化：替换文件系统非法字符，空名回退默认值。 */
    private String sanitizeFileName(String fileName) {
        String name = fileName == null
                ? "cfdata-results.txt"
                : fileName.replaceAll("[\\\\/:*?\"<>|]", "_").trim();
        return name.isEmpty() ? "cfdata-results.txt" : name;
    }

    /**
     * 规范化 MIME：剥离 `;charset=...` 等参数；非法/空值按扩展名兜底。
     *
     * <p>Android 的 {@code ACTION_CREATE_DOCUMENT} 需要具体 MIME，带参数的
     * {@code text/csv;charset=utf-8} 会影响系统文件匹配，因此统一在此归一。</p>
     */
    private String normalizeMime(String mime, String fileName) {
        String base = mime == null ? "" : mime;
        int semicolon = base.indexOf(';');
        if (semicolon >= 0) {
            base = base.substring(0, semicolon);
        }
        base = base.trim();
        if (base.isEmpty() || !base.contains("/")) {
            return guessMime(fileName);
        }
        return base;
    }

    /** 根据扩展名推断 MIME，供系统文件选择器使用。 */
    private String guessMime(String fileName) {
        if (fileName != null && fileName.toLowerCase().endsWith(".csv")) {
            return "text/csv";
        }
        return "text/plain";
    }

    /** dp 转像素，供动态布局使用。 */
    private int dp(int value) {
        return Math.round(value * getResources().getDisplayMetrics().density);
    }

    /** 在 UI 线程弹出一条长 Toast。 */
    private void postToast(String message) {
        mainHandler.post(() -> Toast.makeText(this, message, Toast.LENGTH_LONG).show());
    }

    /** 安静删除临时文件，失败不抛出。 */
    private void deleteQuietly(File file) {
        if (file != null && file.exists()) {
            try {
                // 删除失败不影响主流程（缓存目录清理兜底）。
                file.delete();
            } catch (RuntimeException ignored) {
                // ignore
            }
        }
    }

    /**
     * 关闭并清空当前导出累积状态（持有 {@link #exportLock} 调用）。
     *
     * @return 需要调用方在锁外删除的临时文件，可能为 null
     */
    private File closeAndClearExportLocked() {
        File temp = exportTempFile;
        exportTempFile = null;
        if (exportOutputStream != null) {
            try {
                exportOutputStream.close();
            } catch (IOException ignored) {
                // 关闭失败也继续清理临时文件。
            }
            exportOutputStream = null;
        }
        exportBytes = 0;
        exportInProgress = false;
        pendingExportName = null;
        pendingExportMime = null;
        return temp;
    }

    /** 中止当前正在累积的导出并删除临时文件（不清除保存对话框占用状态）。 */
    private void abortExportAccumulation() {
        File temp;
        synchronized (exportLock) {
            temp = closeAndClearExportLocked();
        }
        deleteQuietly(temp);
    }

    /**
     * 重置全部导出状态并清理临时文件（主线程在页面切换/销毁/渲染进程崩溃时调用）。
     */
    private void resetExportState() {
        File accumulating;
        synchronized (exportLock) {
            accumulating = closeAndClearExportLocked();
            exportDialogPending = false;
        }
        deleteQuietly(accumulating);
        File pending = pendingExportTempFile;
        pendingExportTempFile = null;
        pendingExportFileName = null;
        deleteQuietly(pending);
    }

    /**
     * 在 UI 线程弹出系统“创建文档”界面并记录待复制临时文件。
     *
     * @param fileName 已净化的文件名
     * @param mime MIME 类型；带参数会先归一，空值按扩展名推断
     * @param tempFile 已写入内容的缓存临时文件
     */
    private void launchCreateDocument(String fileName, String mime, File tempFile) {
        boolean stillPending;
        synchronized (exportLock) {
            stillPending = exportDialogPending;
        }
        // 从 finish 到本方法执行之间可能发生页面重载/销毁并 reset 了导出状态，
        // 此时若仍弹窗会与已经清理的状态不一致，故直接丢弃临时文件。
        if (!stillPending) {
            deleteQuietly(tempFile);
            return;
        }
        if (tempFile == null || !tempFile.isFile()) {
            synchronized (exportLock) {
                exportDialogPending = false;
            }
            deleteQuietly(tempFile);
            postToast("导出失败：临时文件不可用");
            return;
        }
        pendingExportFileName = fileName;
        pendingExportTempFile = tempFile;
        Intent intent = new Intent(Intent.ACTION_CREATE_DOCUMENT);
        intent.addCategory(Intent.CATEGORY_OPENABLE);
        // setTypeAndNormalize 再兜底一次，确保系统拿到规范 MIME。
        intent.setTypeAndNormalize(normalizeMime(mime, fileName));
        intent.putExtra(Intent.EXTRA_TITLE, fileName);
        try {
            startActivityForResult(intent, REQUEST_CREATE_DOCUMENT);
        } catch (ActivityNotFoundException e) {
            File pending = pendingExportTempFile;
            pendingExportTempFile = null;
            pendingExportFileName = null;
            synchronized (exportLock) {
                exportDialogPending = false;
            }
            deleteQuietly(pending);
            postToast("没有可用的文件保存界面");
        }
    }

    /**
     * 后台线程把临时文件流式复制到 SAF 目标文件，结束后删除临时文件。
     *
     * @param source 导出临时文件
     * @param target 系统返回的目标 content URI
     * @param name 文件名（仅用于提示）
     */
    private void copyExportToTarget(File source, Uri target, String name) {
        boolean success = false;
        String error = null;
        // "wt" 表示截断覆盖，避免目标文件残留旧内容；流式复制降低内存峰值。
        try (InputStream in = new FileInputStream(source);
             OutputStream out = getContentResolver().openOutputStream(target, "wt")) {
            if (out == null) {
                throw new IOException("无法打开目标文件");
            }
            byte[] buffer = new byte[64 * 1024];
            int read;
            while ((read = in.read(buffer)) != -1) {
                out.write(buffer, 0, read);
            }
            out.flush();
            success = true;
        } catch (IOException | RuntimeException e) {
            error = e.getMessage();
        } finally {
            deleteQuietly(source);
        }
        if (success) {
            mainHandler.post(() -> Toast.makeText(this, "已保存: " + name,
                    Toast.LENGTH_SHORT).show());
        } else {
            final String message = error;
            mainHandler.post(() -> Toast.makeText(this, "保存失败: " + message,
                    Toast.LENGTH_LONG).show());
        }
    }

    @Override
    protected void onActivityResult(int requestCode, int resultCode, Intent data) {
        super.onActivityResult(requestCode, resultCode, data);
        if (requestCode == REQUEST_CREATE_DOCUMENT) {
            Uri target = (resultCode == RESULT_OK && data != null) ? data.getData() : null;
            File temp = pendingExportTempFile;
            String name = pendingExportFileName;
            pendingExportTempFile = null;
            pendingExportFileName = null;
            synchronized (exportLock) {
                exportDialogPending = false;
            }
            if (target == null) {
                deleteQuietly(temp);
                postToast("已取消保存");
                return;
            }
            if (temp == null || !temp.isFile()) {
                deleteQuietly(temp);
                postToast("保存失败：临时文件不可用");
                return;
            }
            try {
                executor.execute(() -> copyExportToTarget(temp, target, name));
            } catch (RejectedExecutionException e) {
                deleteQuietly(temp);
                postToast("保存失败：应用正在退出");
            }
            return;
        }
        if (requestCode == REQUEST_FILE_CHOOSER) {
            if (filePathCallback == null) {
                return;
            }
            Uri[] result = WebChromeClient.FileChooserParams.parseResult(resultCode, data);
            filePathCallback.onReceiveValue(result);
            filePathCallback = null;
        }
    }

    @Override
    public void onBackPressed() {
        if (webView != null && webView.canGoBack()) {
            webView.goBack();
            return;
        }
        super.onBackPressed();
    }

    @Override
    protected void onDestroy() {
        // 取消启动遮罩兜底并清理导出临时文件与状态，避免销毁后误隐藏或遗留缓存。
        cancelReadyFallback();
        resetExportState();
        trustedBridgePrefix = null;
        Process process;
        synchronized (processLock) {
            destroyed = true;
            process = backendProcess;
            backendProcess = null;
        }
        if (process != null) {
            process.destroy();
            try {
                // 给后端短暂优雅退出时间，超时强制杀掉，避免残留进程占用端口。
                if (!process.waitFor(500, TimeUnit.MILLISECONDS)) {
                    process.destroyForcibly();
                }
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                process.destroyForcibly();
            }
        }
        executor.shutdownNow();
        if (webView != null) {
            webView.destroy();
        }
        super.onDestroy();
    }

    /**
     * 暴露给前端的 JS 桥对象。
     *
     * <p>导出采用“开始 → 分块追加 → 结束/中止”流程，内容分片写入缓存临时文件，
     * 避免整文件驻留内存。所有方法均从 WebView JS 线程调用，入口先做轻量来源校验
     * （主线程缓存的可信源前缀），共享状态由 {@link #exportLock} 串行保护。</p>
     */
    public class AndroidBridge {
        /**
         * 返回系统是否处于深色模式（供前端 auto 跟随系统查询）。
         *
         * <p>与原生壳持久化的应用主题模式无关（后者由 {@link #setThemeMode(String)}
         * 管理），始终保持系统深浅色语义不变。</p>
         */
        @JavascriptInterface
        public boolean isDarkMode() {
            if (!isBridgeTrusted()) {
                return false;
            }
            return systemIsDarkMode();
        }

        /** 请求按指定深浅色刷新状态栏/导航栏。 */
        @JavascriptInterface
        public void setDarkModeStatusBar(boolean dark) {
            if (!isBridgeTrusted()) {
                return;
            }
            mainHandler.post(() -> setStatusBarAppearance(dark));
        }

        /**
         * 持久化应用主题模式并刷新原生壳配色。
         *
         * <p>前端 theme store 每次 apply 时调用，使下次启动遮罩/状态栏/导航栏/
         * WebView 背景也跟随应用主题配置。参数仅接受 light/dark/auto（trim 后），
         * 非法值直接忽略；写 prefs 在 JS 桥线程完成（{@code apply()} 异步落盘并同步
         * 更新内存值），随后经 {@link #mainHandler} 在 UI 线程按持久化值解析并刷新，
         * 避免跨线程直接操作 View。loadingView 尚未创建或已隐藏时刷新安全跳过。</p>
         *
         * @param mode 主题模式：light、dark 或 auto（允许首尾空白）
         */
        @JavascriptInterface
        public void setThemeMode(String mode) {
            if (!isBridgeTrusted()) {
                return;
            }
            String parsed = parseThemeMode(mode);
            if (parsed == null) {
                return;
            }
            try {
                getSharedPreferences(PREFS_NAME, MODE_PRIVATE)
                        .edit()
                        .putString(PREF_THEME_MODE, parsed)
                        .apply();
            } catch (RuntimeException e) {
                // 持久化失败极少见：仍继续刷新本次 UI，不因桥调用异常中断前端主题。
            }
            mainHandler.post(() -> applyResolvedNativeTheme());
        }

        /** 前端真正就绪（已连接且配置已加载）：主线程收起启动遮罩。 */
        @JavascriptInterface
        public void onAppReady() {
            if (!isBridgeTrusted()) {
                return;
            }
            mainHandler.post(() -> {
                boolean gone;
                synchronized (processLock) {
                    gone = destroyed;
                }
                cancelReadyFallback();
                if (!gone) {
                    hideLoadingView();
                }
            });
        }

        /** 在 UI 线程显示一条短提示（供导出桥失败路径使用）。 */
        @JavascriptInterface
        public void showToast(String message) {
            if (!isBridgeTrusted() || message == null || message.isEmpty()) {
                return;
            }
            mainHandler.post(() -> Toast.makeText(MainActivity.this, message,
                    Toast.LENGTH_LONG).show());
        }

        /**
         * 开始一次导出：创建缓存临时文件并记录文件名/MIME。
         *
         * @param fileName 前端建议的文件名
         * @param mime Blob 的 MIME；带参数会归一，空值按扩展名推断
         * @return 是否成功开始；已有导出进行中或保存对话框尚未返回时返回 false
         */
        @JavascriptInterface
        public boolean beginSaveFile(String fileName, String mime) {
            if (!isBridgeTrusted()) {
                return false;
            }
            synchronized (exportLock) {
                if (exportInProgress || exportDialogPending) {
                    postToast("已有导出正在进行，请稍后再试");
                    return false;
                }
                File temp;
                try {
                    temp = File.createTempFile("cfdata-export-", ".tmp", getCacheDir());
                } catch (IOException e) {
                    postToast("导出失败：无法创建临时文件");
                    return false;
                }
                try {
                    exportOutputStream = new FileOutputStream(temp);
                } catch (IOException e) {
                    deleteQuietly(temp);
                    postToast("导出失败：无法写入临时文件");
                    return false;
                }
                exportTempFile = temp;
                exportBytes = 0;
                exportInProgress = true;
                pendingExportName = sanitizeFileName(fileName);
                pendingExportMime = normalizeMime(mime, pendingExportName);
                return true;
            }
        }

        /**
         * 追加一段 Base64 内容（长度应为 4 的倍数）。
         *
         * @param base64Chunk Base64 文本；为空时视为成功空操作
         * @return 是否成功追加；编码非法、状态失效或超过大小上限时返回 false
         */
        @JavascriptInterface
        public boolean appendFileChunk(String base64Chunk) {
            if (!isBridgeTrusted()) {
                return false;
            }
            if (base64Chunk == null || base64Chunk.isEmpty()) {
                return true;
            }
            byte[] chunk;
            try {
                chunk = Base64.decode(base64Chunk, Base64.DEFAULT);
            } catch (IllegalArgumentException e) {
                // 非法 Base64 视为本次导出失败，避免写出损坏文件。
                abortExportAccumulation();
                postToast("导出失败：内容编码异常");
                return false;
            }
            File toDelete = null;
            boolean overflow = false;
            boolean failed = false;
            synchronized (exportLock) {
                if (!exportInProgress || exportOutputStream == null) {
                    return false;
                }
                if ((long) exportBytes + chunk.length > MAX_EXPORT_BYTES) {
                    toDelete = closeAndClearExportLocked();
                    overflow = true;
                } else {
                    try {
                        exportOutputStream.write(chunk);
                        exportBytes += chunk.length;
                    } catch (IOException e) {
                        toDelete = closeAndClearExportLocked();
                        failed = true;
                    }
                }
            }
            deleteQuietly(toDelete);
            if (overflow) {
                postToast("导出内容过大（超过 64 MiB），已取消");
                return false;
            }
            if (failed) {
                postToast("导出失败：写入临时文件失败");
                return false;
            }
            return true;
        }

        /** 中止当前导出并清空/删除临时文件（JS 读取/写入失败时调用）。 */
        @JavascriptInterface
        public void abortSaveFile() {
            if (!isBridgeTrusted()) {
                return;
            }
            abortExportAccumulation();
        }

        /** 结束导出：关闭临时文件并交给 UI 线程弹出系统保存界面。 */
        @JavascriptInterface
        public void finishSaveFile() {
            if (!isBridgeTrusted()) {
                return;
            }
            File temp;
            String name;
            String mime;
            boolean failed = false;
            synchronized (exportLock) {
                if (!exportInProgress || exportOutputStream == null) {
                    return;
                }
                name = pendingExportName;
                mime = pendingExportMime;
                try {
                    exportOutputStream.flush();
                    exportOutputStream.close();
                } catch (IOException e) {
                    failed = true;
                }
                exportOutputStream = null;
                temp = exportTempFile;
                exportTempFile = null;
                exportBytes = 0;
                exportInProgress = false;
                pendingExportName = null;
                pendingExportMime = null;
                if (!failed) {
                    // 在锁内置位，防止保存对话框返回前新的导出覆盖 pendingExport*。
                    exportDialogPending = true;
                }
            }
            if (failed) {
                deleteQuietly(temp);
                postToast("导出失败：写入临时文件失败");
                return;
            }
            final File finalTemp = temp;
            final String finalName = name;
            final String finalMime = mime;
            mainHandler.post(() -> launchCreateDocument(finalName, finalMime, finalTemp));
        }
    }
}
