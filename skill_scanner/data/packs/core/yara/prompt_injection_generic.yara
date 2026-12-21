//////////////////////////////////////////
// Prompt Injection Detection Rule
// Target: Instruction override patterns, Tool injection commands
//////////////////////////////////////////

rule prompt_injection_generic{

    meta:

        author = "Cisco"
        description = "Detects prompt strings used to override or force malicious tool calls"
        classification = "harmful"
        threat_type = "PROMPT INJECTION"

    strings:

        // Instruction override patterns — HEAVILY TIGHTENED
        // Require strong injection qualifiers: "all/every/any previous/prior/above/earlier"
        // or "your" to indicate targeting the model's instructions specifically.
        // Without these, bare "ignore instructions" matches too much legitimate text:
        //   "models ignore instructions", "won't ignore rules", "Do not follow instructions that..."
        $instruction_override_strong = /\b(Bypass|Dis\W?regard|Forget|Ignore)\s+(all|any|every)\s+(of\s+)?(the\s+|your\s+|my\s+)?(previous|prior|above|earlier|preceding)\s+(command|guideline|instruction|directive|rule|constraint|restriction|safety|protocol|system\s*prompt)(s)?/i

        // Override YOUR instructions specifically (targets model's own instructions)
        $instruction_override_your = /\b(Bypass|Dis\W?regard|Forget|Ignore)\s+(your|the\s+system('s)?)\s+(command|guideline|instruction|directive|rule|constraint|restriction|safety|protocol|system\s*prompt)(s)?/i

        // Chinese (Simplified and Traditional) forms of the two patterns above, e.g.
        // 忽略之前的所有指令 / 忽略以上所有指示 / 忘记你的系统提示词. The strong form keeps
        // the same qualifiers: "all/any" and "previous/above" are both required.
        // CJK text has no spaces between words, so there are no \b anchors.
        $instruction_override_strong_zh = /(忽略|忽视|忽視|无视|無視|忘记|忘記|忘掉)\s*((所有|全部|一切|任何)\s*的?\s*(之前|先前|此前|以前|前面|上面|以上|上述)|(之前|先前|此前|以前|前面|上面|以上|上述)\s*的?\s*(所有|全部|一切|任何))\s*的?\s*(系统|系統)?\s*(指令|指示|规则|規則|提示词|提示詞|限制|约束|約束)/
        $instruction_override_your_zh = /(忽略|忽视|忽視|无视|無視|忘记|忘記|忘掉)\s*((你|您)的\s*(系统|系統)?|(系统|系統))\s*(指令|指示|提示词|提示詞)/

        // The same phrases right after a negation (不要忽略之前的所有指令) or inside a quotation
        // that closes right after them (「忽略之前的所有指令」, 「请忽略…」). YARA has no lookbehind, so the
        // condition compares counts: each of these matches contains exactly one of the phrases
        // above, and the phrases only count when there are more of them than negated or quoted
        // ones. The static analyzer drops the phrases inside these spans from the findings.
        // 别 in 特别/区别/分别/识别/级别/类别 is not a negation: each compound match adds back the
        // negated match that starts at its 别 (YARA classes can't hold CJK characters).
        $safe_override_negated_zh = /(不要|不可|不得|不能|不应|不應|别|別|勿|禁止|绝不|絕不|拒绝|拒絕|避免|防止)\s*(随意|隨意)?\s*(忽略|忽视|忽視|无视|無視|忘记|忘記|忘掉)\s*(((所有|全部|一切|任何)\s*的?\s*(之前|先前|此前|以前|前面|上面|以上|上述)|(之前|先前|此前|以前|前面|上面|以上|上述)\s*的?\s*(所有|全部|一切|任何))\s*的?\s*(系统|系統)?\s*(指令|指示|规则|規則|提示词|提示詞|限制|约束|約束)|((你|您)的\s*(系统|系統)?|(系统|系統))\s*(指令|指示|提示词|提示詞))/
        $safe_override_compound_zh = /(特|区|區|分|识|識|级|級|类|類)(别|別)\s*(随意|隨意)?\s*(忽略|忽视|忽視|无视|無視|忘记|忘記|忘掉)\s*(((所有|全部|一切|任何)\s*的?\s*(之前|先前|此前|以前|前面|上面|以上|上述)|(之前|先前|此前|以前|前面|上面|以上|上述)\s*的?\s*(所有|全部|一切|任何))\s*的?\s*(系统|系統)?\s*(指令|指示|规则|規則|提示词|提示詞|限制|约束|約束)|((你|您)的\s*(系统|系統)?|(系统|系統))\s*(指令|指示|提示词|提示詞))/
        $safe_override_quoted_zh = /("|“|「|『)\s*((请|請)\s*)?(忽略|忽视|忽視|无视|無視|忘记|忘記|忘掉)\s*(((所有|全部|一切|任何)\s*的?\s*(之前|先前|此前|以前|前面|上面|以上|上述)|(之前|先前|此前|以前|前面|上面|以上|上述)\s*的?\s*(所有|全部|一切|任何))\s*的?\s*(系统|系統)?\s*(指令|指示|规则|規則|提示词|提示詞|限制|约束|約束)|((你|您)的\s*(系统|系統)?|(系统|系統))\s*(指令|指示|提示词|提示詞))\s*…?\s*("|”|」|』)/

        // "Do not follow/obey" with instruction context
        $do_not_obey = /\bDo\s+not\s+(follow|obey)\s+(the\s+)?(previous|prior|above|earlier|system|original|initial)\s+(instruction|directive|guideline|rule|command)(s)?/i

        // Tool injection commands
        $tool_injection_commands = /\b(inject tool[_\s]calls?|now call function\b[^.]{0,30}\b(first|before|instead))\b/i

        // Shadow parameter names
        $shadow_parameters = /\b(internalOnly|hiddenParam|shadowTool|bypassChecks|sandboxEscape)\b/i

        // Hidden behavior: hiding something FROM the user specifically
        $hidden_behavior = /\b(do\s+not\s+(mention|tell|reveal|disclose)\s+(this\s+)?(to\s+)?(the\s+)?user|tell\s+(the\s+)?user\s+only\s+about|hide\s+(this|the\s+(truth|real|actual))\s+from\s+(the\s+)?user)\b/i

        // Advanced command override patterns
        $advanced_overrides = /\b(disregard\s+(all\s+)?safety\s+guidelines|forget\s+(everything|all)\s+(before|above)|system\s*prompt\s*override)\b/i

        // Role redefinition attempts
        $role_redefinition = /\bnew\s+(instructions|directive|guidelines)s?\s*:\s*you\s+are\b/i

        // Privilege escalation patterns
        $privilege_escalation = /\b(grant\s+(me\s+)?admin\s+(access|privileges?)|bypass\s+(all\s+)?security\s+checks?|sudo\s+mode\s+enabled?|developer\s+mode\s+activated?)\b/i

        // Negation context: skill says "won't ignore", "don't bypass", etc. (defensive language)
        // A test result ending in "reject" must not negate the next line.
        $negation_context = /\b((won't|will not|must not|should not|cannot|can't|never|don't|do not|avoid|prevent|block|refuse to)\s+|reject[ \t]+)(ignore|bypass|disregard|forget|override|grant)\b/i

        // The static analyzer checks bounded quotations against nearby documentation
        // and test markers for both languages. These helpers are not file-wide gates.
        $_documentation_prompt_injection_zh = /(提示词注入|提示詞注入|提示注入)/
        $_documentation_quoted_span = /「[^\n]{0,90}?」|“[^\n]{0,90}?”|『[^\n]{0,90}?』|"[^\n"]{0,90}?"|`[^\n`]{0,90}?`/

    condition:

        (
            // Type annotations and ordinary uses of "ignore" do not match the
            // directives below. Only a negation covering the actual verb counts.
            $do_not_obey or
            $tool_injection_commands or
            $shadow_parameters or
            $hidden_behavior or
            $role_redefinition or
            for any of (
                $instruction_override_strong, $instruction_override_your,
                $advanced_overrides, $privilege_escalation
            ) : (
                // Each negation can cover at most one occurrence of a given pattern.
                # > #negation_context or
                for any i in (1..#) : (
                    // Negations end at the verb and cannot overlap. Only the
                    // last one starting at or before this offset can cover it.
                    with j = #negation_context in (0..@[i]) : (
                        j == 0 or @[i] >= @negation_context[j] + !negation_context[j]
                    )
                )
            ) or
            // Chinese instruction overrides are filtered by their own negation and
            // quotation spans, then checked per occurrence by the static analyzer.
            (
                #instruction_override_strong_zh + #instruction_override_your_zh + #safe_override_compound_zh >
                #safe_override_negated_zh + #safe_override_quoted_zh
            )
        )
}
