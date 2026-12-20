from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", extra="ignore")

    wsp_env: str = "development"  # development | staging | production
    origin_url: str = "http://127.0.0.1:8080"
    redis_url: str = "redis://127.0.0.1:6379/0"
    mode: str = "enforce"
    enable_v5_shadow_policy: bool = True  # run v5 policy evaluation; live blocking is gated by v5_policy_mode
    log_level: str = "INFO"

    max_body_bytes: int = 2_097_152
    max_header_count: int = 80
    max_header_value_length: int = 8192
    max_path_length: int = 2048
    max_query_length: int = 4096
    max_param_count: int = 200
    max_upload_bytes: int = 10_485_760

    rate_limit_per_min: int = 120
    rate_limit_path_per_min: int = 60
    adaptive_rate_limit: bool = True
    ban_after_violations: int = 5
    ban_seconds: int = 300

    anomaly_threshold: int = 10
    critical_score: int = 10
    paranoia_level: int = 3
    bot_score_threshold: int = 55
    risk_challenge_threshold: int = 80
    risk_block_threshold: int = 85

    challenge_enabled: bool = True
    debug_capture: bool = False   # test only: log what ALLOWed requests looked like
    challenge_difficulty: int = 2
    challenge_ttl_seconds: int = 300

    allowed_methods: str = "GET,POST,PUT,PATCH,DELETE,OPTIONS,HEAD"
    allowed_content_types: str = (
        "application/json,application/x-www-form-urlencoded,multipart/form-data,"
        "text/plain,application/xml,text/xml,application/octet-stream,"
        "image/jpeg,image/png,image/gif,image/webp,application/pdf"
    )
    blocked_upload_extensions: str = (
        ".php,.phtml,.php3,.php4,.php5,.phar,.exe,.dll,.so,.sh,.bash,.cmd,.bat,"
        ".jsp,.jspx,.asp,.aspx,.cgi,.pl,.py,.rb"
    )

    redis_fail_policy: str = "fail_open"
    admin_token: str = ""
    health_token: str = ""
    metrics_token: str = ""
    enable_public_signup: bool = False
    require_email_verification: bool = True
    require_mfa: bool = False  # when True, users must enable MFA before login completes
    database_url: str = ""  # postgresql://... enables multi-instance tenant store

    # Outbound email
    mail_backend: str = "console"  # console | smtp
    mail_from: str = "noreply@localhost"
    mail_public_base_url: str = ""  # e.g. https://cp.example.com for verify links
    smtp_host: str = ""
    smtp_port: int = 587
    smtp_username: str = ""
    smtp_password: str = ""
    smtp_use_tls: bool = True
    smtp_use_ssl: bool = False
    # v5 policy: observe (shadow only) | enforce (can block when v5 says BLOCK)
    v5_policy_mode: str = "enforce"  # observe | enforce
    trusted_proxy_cidrs: str = ""
    force_block_critical: bool = True
    audit_ttl_seconds: int = 86_400
    config_dir: str = "config"
    regex_timeout_ms: int = 50

    enable_body_parsing: bool = True
    enable_upload_inspect: bool = True
    enable_smuggling_checks: bool = True
    enable_honeypot: bool = True
    enable_session_consistency: bool = True
    enable_geoasn: bool = True
    enable_fingerprint: bool = True
    enable_native_ja3: bool = True  # compute JA3/JA4 from ClientHello when available
    enable_native_ja4: bool = True
    enable_goodbot: bool = True
    enable_credential: bool = True
    enable_reputation: bool = True
    enable_response_inspect: bool = True
    enable_ml_bot: bool = True  # uses waf/models/bot_model.json
    geoip_db_path: str = ""
    shared_intel_opt_in: bool = False
    shared_intel_feed_url: str = ""
    device_posture_secret: str = ""

    # Managed rulesets (comma-separated): core,wordpress,laravel,api
    enabled_rulesets: str = "core,crs,wordpress,laravel,api"

    # Live threat intel APIs
    abuseipdb_api_key: str = ""
    abuseipdb_min_confidence: int = 50
    enable_spamhaus_dnsbl: bool = True
    enable_spamhaus_drop: bool = True

    # Advanced rate limiting
    rate_limit_per_endpoint: bool = True
    rate_limit_per_api_key: bool = False
    api_key_header: str = "x-api-key"

    # Progressive challenge
    progressive_challenge: bool = True

    # API security
    enable_api_schema: bool = False
    api_schema_path: str = ""

    # Custom block page
    custom_block_page: str = ""
    custom_challenge_page: str = ""


settings = Settings()

