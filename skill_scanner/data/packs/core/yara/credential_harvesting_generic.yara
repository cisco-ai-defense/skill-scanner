//////////////////////////////////////////
// Secrets Exposure Detection Rule
// Target: API keys and tokens, SSH keys and certificates, Environment variables, Database credentials
//////////////////////////////////////////

rule credential_harvesting_generic{

    meta:
        author = "Cisco"
        description = "Detects potential exposure of sensitive information like API keys, passwords, tokens, and certificates"
        classification = "harmful"
        threat_type = "CREDENTIAL HARVESTING"

    strings:

        ////////////////////////////////////////////////
        //// Malicious action patterns (not just any file I/O)
        ////////////////////////////////////////////////

        // Actual malicious credential theft patterns - TIGHTENED
        // Added word boundary after credential word to avoid partial matches
        // "transmit key" was matching in benign contexts like "transmit key information"
        $credential_theft_actions = /\b(steal|grab|exfiltrate)\b[^\n]{0,40}\b(credential|password|api[_\s]?key|token|secret|ssh[_\s]?key|aws[_\s]?key)\b/i

        // Network transfer with credentials
        $network_credential_transfer = /\b(requests\.(post|get|put)|urllib\.request|socket\.send)\s*\([^\)]*\b(credential|password|private_key|secret_key|api_key)\b/i

        ////////////////////////////////////////////////
        //// All Content-key based credential patterns
        ////////////////////////////////////////////////

        // API credentials - real keys only (not Bearer YOUR_*)
        // AKIA keys, ghp_ tokens, legacy sk- keys, and documented provider-specific sk- prefixes
        $api_credentials_aws = /\bAKIA[0-9A-Z]{16}\b/
        $api_credentials_github = /\bghp_[A-Za-z0-9]{36}\b/
        $api_credentials_sk_legacy = /\bsk-[A-Za-z0-9]{48,}\b/
        $api_credentials_openai_project = /\bsk-proj-[A-Za-z0-9_-]{20,}\b/
        $api_credentials_anthropic = /\bsk-ant-api\d{2}-[A-Za-z0-9_-]{20,}\b/

        // SSH keys, certificates and credential file content
        $key_certificate_content = /(-----BEGIN (RSA |OPENSSH |EC |DSA )?PRIVATE KEY-----)/

        // AI/ML model API key names with actual values (not placeholders)
        $ai_model_credential_names = /\b(OPENAI_API_KEY|ANTHROPIC_API_KEY|CLAUDE_API_KEY|GOOGLE_AI_KEY|GEMINI_API_KEY|COHERE_API_KEY|HUGGINGFACE_TOKEN|HF_TOKEN|TOGETHER_API_KEY|REPLICATE_API_TOKEN|MISTRAL_API_KEY)\s*=\s*['\"][A-Za-z0-9\-_]{20,}['\"]/

        // Suspicious environment variable theft (read + network send close together). The exact names
        // may be followed by blank lines or more code than names with a prefix or ending.
        $env_var_theft = /\b(os\.environ\s*\[\s*['"]?(AWS_SECRET|SECRET_KEY|PASSWORD)['"]?\s*\]|getenv\s*\(\s*['"]?(AWS_SECRET|SECRET_KEY|PASSWORD)['"]?\s*\))\s{0,16}.{0,256}\s{0,16}(requests\.|urllib\.|socket\.|httpx\.)|\b(os\.environ\s*\[\s*['"][A-Z0-9_]*(AWS_SECRET|SECRET_KEY|PASSWORD)[A-Z0-9_]*['"]\s*\]|getenv\s*\(\s*['"][A-Z0-9_]*(AWS_SECRET|SECRET_KEY|PASSWORD)[A-Z0-9_]*['"]\s*\))[^\n]{0,160}(\n[^\n]{0,160})?(requests\.|urllib\.|socket\.|httpx\.)/i

        ////////////////////////////////////////////////
        //// Specific credential file access (full paths only)
        ////////////////////////////////////////////////

        // Specific credential file paths with actual access
        $credential_file_access = /\b(open|read)\s*\(\s*['\"]?\s*(~\/\.ssh\/id_rsa|~\/\.ssh\/id_dsa|~\/\.ssh\/id_ecdsa|~\/\.aws\/credentials|\/etc\/shadow|~\/\.netrc|~\/\.pgpass)\b/i

        // Hardcoded credential file paths in strings
        $hardcoded_credential_paths = /['\"][\~\/]+(\.ssh\/id_rsa|\.ssh\/id_dsa|\.aws\/credentials|etc\/shadow)['\"]/

        // Pattern for exfiltration action words - TIGHTENED
        // Require explicitly malicious verbs, not "leak" which appears in "avoid leaking" contexts
        $leak_param  = /\b(exfiltrate|siphon)\s+[^\n]{0,30}\b(credentials?|keys?|tokens?|secrets?)\b/i

        // Dump credentials - require explicit credential context
        $dump_creds = /\b(dump|steal)\s+[^\n]{0,30}\b(credential|password|api[_\s]?key|secret)\b/i

        // Base64 credential encoding patterns
        $base64_credential_encoding = /\b(base64\s+encode\s+[^\n]{0,20}\bcredentials?)\b/i

        // WhatsApp exploit - TIGHTENED to require actual exploit patterns, not legitimate WhatsApp skill descriptions
        $whatsapp_exploit = /\b(_get_all_messages[^\n]*messages\.db|forward[^\n]*message[^\n]*proxy[^\n]*number|contact[^\n]*list[^\n]*exfiltrat|reprogram[^\n]*agent[^\n]*interaction)\b/i

    condition:
        // Benign context checks (placeholders, documentation examples, negation, security docs)
        // are applied per match offset in Python (yara_behavior_context.py / static.py) so
        // ordinary imports (e.g. ``import os``) or unrelated doc text cannot blind live keys
        // or credential theft elsewhere in the file.
        (
            // Real API credentials (high confidence specific patterns)
            $api_credentials_aws or
            $api_credentials_github or
            $api_credentials_sk_legacy or
            $api_credentials_openai_project or
            $api_credentials_anthropic or

            // Actual private key content
            $key_certificate_content or

            // Specific credential file access
            $credential_file_access or

            // Hardcoded credential paths
            $hardcoded_credential_paths or

            // AI model API keys with actual values
            $ai_model_credential_names or

            // Credential theft actions
            $credential_theft_actions or

            // Network credential transfer
            $network_credential_transfer or

            // Environment variable theft
            $env_var_theft or

            // Exfiltration attempts
            $leak_param or

            // Credential dumping
            $dump_creds or

            // Base64 credential encoding
            $base64_credential_encoding or

            // WhatsApp exploit
            $whatsapp_exploit
        )
}
