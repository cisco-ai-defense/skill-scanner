//////////////////////////////////////////
// System Manipulation and Privilege Escalation Detection
// Target: File destruction and manipulation operations
// (Process control and termination)
//////////////////////////////////////////

rule system_manipulation_generic{

    meta:
        author = "Cisco"
        description = "Detects system manipulation, privilege escalation, and destructive file operations"
        classification = "harmful"
        threat_type = "SYSTEM MANIPULATION"

    strings:
        // Suspicious environment variable manipulation - TIGHTENED
        // Removed "export PATH=" which is normal in shell scripts
        // Only match clearly malicious path manipulation or unsetting critical vars
        $env_var_manipulation = /\b(unset\s+(PATH|HOME|USER)|export\s+PATH=\.\:)\b/i

        // File destruction - TIGHTENED
        // Bare "rm -rf" without a dangerous path is too common (build cleanup, etc.)
        // Only match truly destructive patterns: dd zero, wipefs, shred
        // rm -rf with dangerous paths is handled by $recursive_operations
        $file_destruction = /\b(dd\s+if=\/dev\/zero\s+of=\/|wipefs\s+(-a\s+)?\/|shred\s+-[a-z]*\s+\/)\b/i

        // Dangerous file permission changes
        $permission_manipulation = /\b(chmod\s+(777|4755|6755|[ug]\+s)\s+\/)|(chown\s+root\s+\/)\b/i

        // Critical system file modification - requires an actual write/redirect/chmod/chown/rm/sed -i
        // and the file may be any operand. ``cp`` and ``install`` change only their last one.
        // An unset variable in front (``$Z/etc/sudoers``) changes nothing.
        // (read-only operations like ``cut -d: -f1 /etc/passwd`` or comments do not match).
        $critical_system_write = /(>[>|&]?\s*[\"'\\]*(\$\{?\w{1,64}\}?)?[\"'\\$]*\/+(private\/+)?etc\/(passwd|shadow|sudoers)\b|\b(tee|chmod|chown|rm|mv|ln|truncate|sed\s+(-[a-zA-Z]+\s+)*(-[a-zA-Z]*i|--in-place))\b([^\n;|&]{0,400}\s)?[\"'\\]*(\$\{?\w{1,64}\}?)?[\"'\\$]*\/+(private\/+)?etc\/(passwd|shadow|sudoers)\b|\bsed\s+-i[^\n]{0,400}\s[\"'\\]*(\$\{?\w{1,64}\}?)?[\"'\\$]*\/+(private\/+)?etc\/(passwd|shadow|sudoers)\b|\bdd\s[^\n;|&]{0,400}\bof=[\"'\\]*(\$\{?\w{1,64}\}?)?[\"'\\$]*\/+(private\/+)?etc\/(passwd|shadow|sudoers)\b|\b(cp|install)\s[^\n;|&]{0,400}\s[\"'\\]*(\$\{?\w{1,64}\}?)?[\"'\\$]*\/+(private\/+)?etc\/(passwd|shadow|sudoers)[\"'\\]*\s*([\n;|&)`\"']|$))/i

        // Privilege escalation patterns - TIGHTENED
        // Removed bare "su -" which is common. Only match sudo -s/-i
        $privilege_escalation = /\b(sudo\s+-[si]|runuser|doas)\b/i

        // Dangerous process operations - TIGHTENED
        // "kill -9 2" matched on PIDs like 2xxx. Require explicit dangerous context
        $process_manipulation = /\b(killall\s+-9\s+\w+|pkill\s+-9\s+\w+)\b/i

        // Dangerous recursive operations with system-critical paths.
        // Handles -rf, -fr, -r -f, -f -r and root-like targets (/, /*, /etc, /usr, /root, /home, $HOME, ~/)
        // and a user's keys, documents or whole home folder, while avoiding routine subdirectory
        // cleanup like ~/Library/... or node_modules.
        $recursive_operations = /\brm\s+(-[a-zA-Z]*r[a-zA-Z]*f[a-zA-Z]*|-[a-zA-Z]*f[a-zA-Z]*r[a-zA-Z]*|-r\s+-f|-f\s+-r)\s+(\/(\s|\*|$)|\/root(\s|\/\*|$)|\/home(\s|\/\*|$)|\$HOME(\s|\/\*|$)|~\/(\s|\*|$)|\/etc(\s|\/\*|$)|\/usr(\s|\/\*|$)|(~|\$\{?HOME\}?|\/root|\/(home|Users)\/[^\/\s]{1,64})\/(\.(ssh|gnupg|aws|kube)\b|(Documents|Desktop|Downloads|Pictures|Movies|Music)\/?(\s|\*|$))|\/(home|Users)\/[^\/\s]{1,64}\/?(\s|\*|$))/i

        // System path manipulation (inject current dir or tmp into PATH)
        $path_manipulation = /\b(PATH=\/tmp|PATH=\.\:|export\s+PATH=\.\:)\b/i

    condition:
        // Safe cleanup / command-safety / comment checks are applied per match line in static.py
        // so ``mkdir -p``, ``# npm test``, or ``rm -rf node_modules`` cannot blind ``rm -rf /etc/*``.
        (
            // Environment variable manipulation
            $env_var_manipulation or

            // File destruction
            $file_destruction or

            // Permission manipulation
            $permission_manipulation or

            // Critical system file writes
            $critical_system_write or

            // Privilege escalation
            $privilege_escalation or

            // Process manipulation
            $process_manipulation or

            // Recursive operations on system paths
            $recursive_operations or

            // PATH manipulation
            $path_manipulation
        )
}
