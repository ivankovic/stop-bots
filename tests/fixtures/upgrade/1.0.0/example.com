# Site configuration for example.com
# Test fixture for stop-bots project

server {
    # BEGIN stop-bots (DO NOT EDIT)
    set $stop_bots_block 0;
    if ($http_user_agent ~* "accesson-ir-sweep|adaptive-bot|ads-txt-crawler|adscan|AdsNexusBot|AdsTxtBot|AgentReadinessScanner|AgentTrustBot|AIScan|ApcosysBot|app-ads-crawler|ArgusScanner|AssetCheck|AtomicEdge|exposure-audit|bearblog-outreach|BesaCrawler|bgp-scan|BitSightBot|BlogSearchBot|BotDetectorScanner|br-crawler|BrokenLinksBot|BugBountyScanner|cam-scanner|CameraScanner|CareerPageBot|CGrab|CiscoScanner|CiscoSSLVPNScanner|CloudAnchor|CMS-Checker|CMS-Detector|cms-port-check|CMS-Scanner|CMSFingerprint|CohereBot|cold-email-radar|CopyMightBot|Cortex-Xpanse|CriminalIP|CrolBot|CSSCheck|CT-WP-Scanner|CyberConvoyScout|darkalgo-research|DataFoundationResearch|DefaultsExposed|DomainMetaDataBot|DomainScores|DomainSignalAudit|email-guesser|eManagerBot|EnvScanner|ExchangeScanner|Exposure-Scanner|ExposureScanner|ExposureWatch|FastScan|FastSourceScanner|feroxbuster|fingerprint-scan|FlowIQ|foda-scanner|ForestEngine|ForestScanner|form-pilot|SQLiScan|FossickBot|FreePBX-Scanner|gbrmss|getdomaindata|gitscan|PAN GlobalProtect|GlobRadarBot|Web Pentest|goodbot.sh|Googlebot\/|Googlebot|GoScanner|GulperBot|HackerRepos|HaloSecurity|Hello World|Hello, World|HelloScan|hexide-ct-indexer|HighPerfScanner|http-vs-https|HTTPHeadersCheck|HuaweiCrawler|HUNT-Bot|CompanyPage-Scraper|IndieIndexBot|InfinitDocContactFinder|Infrawatch|internal-scan|InternetData.io|ip_scanner|ipbase-scanner|HTTP Banner Detection|ipscan|IronFountain|IssabelCheck|jscrawler|Keydrop|DNSRenewal-Study|l9explore|l9tcpid|LaravelDetector|LaunchLensContactBot|LeadHausBot|leak.info|Linux Gnu|LohiSoftBot|MeasureboardResearch|MentoDomainAudit|metaphor-data-pipeline|MetodaSearchBot|WinRM Client|Milesight|MistralBot|ModatScanner|msh-pdfmin|nameserver-checker|netapi.com|NetScaler-Scanner|security research scanner|NetsurferBot|NewsletterFormResearch|nextjs-scanner|NextJSDetector|nextscan|nginx-loadcheck|NoctraRecon|GNSSInternetRadio|NuFoundersLeadResearch|Nxploited|obsrvr.net|opr-crawler|osentix|osint-scanner|pathscan|pbx-fleet-scan|peers-researcher-index|PisarBot") {
        set $stop_bots_block 1;
    }
    if ($http_user_agent ~* "PlytikBot|PolylaneScan|PragmaticSecurity|presignscan|proximity-sweep|proxy_checker|public-homepage-check|PublicWWWBot|ncsrv|QlyzeBot|Qwantbot|r00ts3c|RankPulseBot|rapblaze|rawgrab|Reacon-Technology|RecordedFuture|research-scan|RootCrawl|RootEvidence|RTSP-Scanner|SaaSBrowserBot|ScalinthBot|scanfleet|ScanProxy|scrape_central|user agents strings|SecurityAudit|SecurityResearch|SecurityScanner|SEOJuice|SERankingBacklinksBot|Shadowserver|Silovik|SleepBot|smallweb-check|SmarterMail-Scanner|Software Security Research|SofyaBot|SonarPrime|SPARK COMMIT|sponsorsearch-validation|statamic-lead-research|StumbleBot|tchelebi|TechLeadsBot|TechSpyBot|TokenadeResearch|TrustedByPeople|tttx.net|txtbot.net|ucp-crawler|Umai-Scanner|understory|VantageResearchScanner|visionheight|vitesweep|VPN-Scanner|VULN-Audit|vuln_scanner|WanScanner|watrsearch|Web Downloader|WebAnalyzer|WebatlaBot|WebReviveBot|website-analysis|webXtrendBot|what-vpn|wkscan|WordPressPostChecker|WP-Safe-Scanner|WPDirectoryBot|yacycrawler|YepBot|iisec.ac.jp|zern-scanner|zmap-proxy-probe") {
        set $stop_bots_block 1;
    }
    set $stop_bots_path $uri;
    if ($request_uri ~ "^(/[^?%#\\\]*)(\?.*)?$") {
        set $stop_bots_path $1;
    }
    if ($stop_bots_path ~ "//|/\.\.?(/|$)") {
        set $stop_bots_path $uri;
    }
    if ($stop_bots_path ~* "^(/blog/|/robots\.txt$)") {
        set $stop_bots_block 0;
    }
    if ($stop_bots_trusted) {
        set $stop_bots_block 0;
    }
    if ($stop_bots_block) {
        return 410;
    }
    limit_req zone=stop_bots_untrusted burst=11 nodelay;
    limit_req_status 429;
    location = /robots.txt {
        alias /etc/stop-bots/nginx/robots.txt;
        default_type text/plain;
    }
    # END stop-bots

    listen       80;
    listen       [::]:80;
    server_name  example.com www.example.com;

    access_log  /var/log/nginx/example.com.access.log;
    error_log   /var/log/nginx/example.com.error.log;

    root        /var/www/example.com/html;
    index       index.html;

    # Bot protection settings
    # These would be managed by stop-bots
    
    location / {
        try_files $uri $uri/ =404;
    }

    location /wp-admin/ {
        # Additional protection for admin area
        allow 192.168.1.0/24;
        deny all;
    }

    location = /favicon.ico {
        log_not_found off;
        access_log off;
    }

    location = /robots.txt {
        allow all;
        log_not_found off;
        access_log off;
    }

    # Deny access to hidden files
    location ~ /\. {
        deny all;
        access_log off;
        log_not_found off;
    }
}
