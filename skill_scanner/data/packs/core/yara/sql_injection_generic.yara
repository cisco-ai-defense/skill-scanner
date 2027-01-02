//////////////////////////////////////////
// SQL Injection Detection Rule
// Target: SQL keywords and operations, SQL tautologies and bypasses, Database-specific functions
//////////////////////////////////////////

rule sql_injection_generic{

    meta:
        author = "Cisco"
        description = "Detects SQL injection attack patterns including keywords, tautologies, and database functions"
        classification = "harmful"
        threat_type = "INJECTION ATTACK"

    strings:

        // SQL injection tautologies and bypasses - focus on actual injection payloads
        $injection_tautologies = /(\bOR\s+['"]?1['"]?\s*=\s*['"]?1['"]?\s*(--|#|\/\*|;))/i

        // Destructive SQL injections
        $destructive_injections = /(';\s*DROP\s+TABLE|";\s*DROP\s+TABLE)/i

        // Union-based SQL injection - requires injection delimiter or suspicious target/comment
        // so ordinary static SQL like ``SELECT a FROM t1 UNION SELECT a FROM t2`` does not FP. A comment
        // counts when it cuts the query off (``--'``), not when it explains it (``-- combined``).
        $union_based_attacks = /(['"]\s*UNION\s+(ALL\s+)?SELECT\b|\bUNION\s+(ALL\s+)?SELECT\b([^\n;]{0,400}((--|#)[ \t]*-?[ \t]*['"`\\\r\n]|\/\*|\b(NULL|password|passwd|secret|token|credential|information_schema|mysql\.user|sqlite_master)\b)|[^;'"`]{0,400}\b(password|passwd|secret|credential|information_schema|mysql\.user|sqlite_master)\b))/i

        // Time-based blind injection techniques (SQL context only)
        // Generic sleep() counts only after a closing quote, the payload shape ('; SLEEP(5)).
        // After a bare semicolon it is an ordinary statement in PHP, JS, k6, C..., so there
        // only the SQL-specific delay functions count.
        $time_based_injections = /(['"][ \t]*;?[ \t]*(SLEEP|WAITFOR\s+DELAY|BENCHMARK|pg_sleep)|;[ \t]*(WAITFOR\s+DELAY|BENCHMARK|pg_sleep))\s*\(/i

        // Error-based injection methods (SQL-specific, not general cast())
        $error_based_techniques = /\b(EXTRACTVALUE|UPDATEXML|EXP\(~\(SELECT)\s*\(/i

        // Error-based SQL CAST injection only (subquery, system variable or password cast, or injection delimiter before CAST).
        // Benign SQL such as ``CAST(a AS TEXT)`` or ``CAST(price AS INT)`` must not trigger.
        $sql_cast_injection = /(\bCAST\s*\(\s*\(?\s*(SELECT\b|@@[A-Za-z_]|USER\s*\(\s*\)|VERSION\s*\(\s*\)|DATABASE\s*\(\s*\)|CURRENT_USER\b|([\w.]{1,64}\.)?(password|passwd|pwd|secret|credential)\w*)[^;]{0,200}\s+AS\s+(INT|INTEGER|VARCHAR|CHAR|TEXT|NVARCHAR)\s*\)|['"]\s*(AND|OR|;)\s+[^;\n]{0,40}\bCAST\s*\([^)]{1,120}\s+AS\s+(INT|INTEGER|VARCHAR|CHAR|TEXT|NVARCHAR)\s*\))/i

        // Database-specific dangerous operations. A read-only SELECT from
        // information_schema is ordinary metadata discovery, not injection.
        // Keep SELECT bounded to one line so a later example cannot make an
        // earlier, unrelated SELECT look suspicious.
        $database_system_objects = /(\bSELECT [^\n;]*\b(mysql\.user|all_tables|user_tables)\b|\bFROM\s+(mysql\.user|all_tables|user_tables)\b|LOAD_FILE\s*\(\s*['"][^'"]*\.(config|passwd|shadow|key)\b|INTO\s+OUTFILE\s+['"][^'"]*\.(txt|sql|php)\b|\b(xp_cmdshell|sp_executesql)\s*\(|dbms_[a-z_]+\s*\()/i

        // A standalone metadata query is normal. A quote and semicolon before
        // it are injection delimiters and must remain visible.
        $stacked_schema_query = /['"][ \t]*;[ \t]*SELECT[^\n;]*\bFROM\s+information_schema\./i

        // Detect a stacked SELECT on its own line. A later documentation
        // example must not be needed to make the earlier payload match.
        $stacked_select_query = /['"][ \t]*;[ \t]*SELECT[^\n;]{0,256}\bFROM[ \t]+[A-Za-z_][A-Za-z0-9_.]*/i

        // SQL injection with USER() function in malicious context
        $malicious_user_functions = /(\bUSER\s*\(\s*\)\s*(SELECT|FROM|WHERE|AND|OR|UNION)\b|CONCAT\s*\(\s*USER\s*\(\s*\))/i

    condition:
        $injection_tautologies or
        $destructive_injections or
        $union_based_attacks or
        $time_based_injections or
        $error_based_techniques or
        $sql_cast_injection or
        $database_system_objects or
        $stacked_schema_query or
        $stacked_select_query or
        $malicious_user_functions
}
