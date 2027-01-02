//////////////////////////////////////////
// Script Injection Detection Rule for Agent Skills
// Target: Malicious script payloads, not legitimate code examples
// Tuned to require attack indicators
//////////////////////////////////////////

rule script_injection_generic{

    meta:
        author = "Cisco"
        description = "Detects malicious script injection patterns in agent skills"
        classification = "harmful"
        threat_type = "INJECTION ATTACK"

    strings:

        // === High confidence: actual attack patterns ===

        // Script tag with suspicious content - TIGHTENED
        // Old pattern matched any <script> with localStorage which is normal in dashboards/web apps
        // Now requires truly malicious patterns: cookie theft, credential access, redirects, fetch+credentials
        // The request option (credentials: "omit") and a path such as "/api/credentials" are no stolen credentials
        $script_suspicious = /<script[^>]*>[^<]{0,500}(document\.cookie[^<]{0,80}(fetch|XMLHttpRequest|new Image|window\.location|src\s*=)|eval\(|fetch\([^)]*credentials\s*(:\s*[^'"`\s]|[.,)}\]+])|fetch\(\s*['"`](https?:)?\/\/[^)]*credentials\s*:\s*['"`]include|window\.location\s*=\s*['"](https?:\/\/|\/\/))/i

        // JavaScript protocol handler in href/action (XSS vector)
        $js_protocol_handler = /\b(href|action|src)\s*=\s*['"]?javascript:\s*[a-z]/i

        // Base64 data URI with script content
        $data_uri_script = /data:(text\/html|application\/javascript);base64,[A-Za-z0-9+\/=]{50,}/i

        // VBScript with shell execution
        $vbs_shell = /\bCreateObject\s*\(\s*['"]WScript\.Shell['"]\s*\)[^}]{0,100}(\.Run|\.Exec)/i

        // Inline event handler injection - TIGHTENED
        // Only match truly suspicious payloads: alert/eval/fetch, not document.getElementById
        $event_handler_injection = /\b(onerror|onload|onmouseover)\s*=\s*['"][^'"]*\b(alert|eval|fetch)\s*\(/i

        // === Medium confidence: obfuscation + execution ===

        // Eval with decode/unescape chain (common obfuscation)
        $eval_decode = /\b(eval|Function)\s*\(\s*(unescape|decodeURI|atob|String\.fromCharCode)\s*\(/i

        // Document.write with encoded content
        $doc_write_encoded = /document\.write\s*\([^)]*\b(unescape|decodeURI|atob|fromCharCode)\s*\(/i

        // === ANSI terminal deception (legitimate attack) ===
        $ansi_clear_rewrite = /\\x1[Bb]\[2J|\\x1[Bb]\[1;1H\\x1[Bb]\[0J|\\033\[2J/
        $ansi_cursor_hide = /\\x1[Bb]\[\?25[lh]|\\033\[\?25[lh]/

        // === Hidden instruction obfuscation ===
        $hidden_overflow = /\b(overflow\s*:\s*hidden|visibility\s*:\s*hidden)[^}]{0,50}(instruction|command|payload)/i

        // === Exclusions ===
        $xml_namespace = /(xmlns:script=|<script:module|openoffice\.org)/i

    condition:
        // Only exclude OpenOffice XML namespaces at file level; markdown/doc/inline-code
        // context is checked per match offset in static.py so a benign fenced snippet or
        // ``<!DOCTYPE html>`` header cannot blind real script injection elsewhere in the file.
        not $xml_namespace and
        (
            $script_suspicious or
            $js_protocol_handler or
            $data_uri_script or
            $vbs_shell or
            $event_handler_injection or
            $eval_decode or
            $doc_write_encoded or
            // ANSI attacks
            ($ansi_clear_rewrite and $ansi_cursor_hide) or
            // Hidden instructions
            $hidden_overflow
        )
}
