/*
  embedded_secrets.yar - credentials compiled into the app.

  If an app ships a cloud key or a private key, everyone who downloads the app has
  it, and the capture will usually show it being used. Each rule matches the
  documented format of one credential type. A match is a candidate: confirm it's live
  and in scope before you report it, and never paste the value into a ticket.
*/

rule Secret_AWS_Access_Key_ID
{
    meta:
        mitre_attack = "T1552.001"
        description = "AWS access key ID (AKIA long-term, ASIA temporary)"
    strings:
        $k = /\b(AKIA|ASIA)[A-Z0-9]{16}\b/ ascii wide
    condition:
        $k
}

rule Secret_Google_API_Key
{
    meta:
        mitre_attack = "T1552.001"
        description = "Google API key (AIza prefix, 39 characters). Often restricted and meant to be public in mobile apps; check its restrictions before calling it a finding"
    strings:
        $k = /AIza[0-9A-Za-z_\-]{35}/ ascii wide
    condition:
        $k
}

rule Secret_Private_Key_PEM
{
    meta:
        mitre_attack = "T1552.001"
        description = "PEM private key block"
    strings:
        $rsa = "-----BEGIN RSA PRIVATE KEY-----" ascii wide
        $ec = "-----BEGIN EC PRIVATE KEY-----" ascii wide
        $p8 = "-----BEGIN PRIVATE KEY-----" ascii wide
        $ssh = "-----BEGIN OPENSSH PRIVATE KEY-----" ascii wide
    condition:
        any of them
}

rule Secret_Slack_Token
{
    meta:
        mitre_attack = "T1552.001"
        description = "Slack token (xoxb / xoxp / xoxa / xoxo / xoxr / xoxs)"
    strings:
        $k = /xox[abposr]-[0-9A-Za-z\-]{10,}/ ascii wide
    condition:
        $k
}

rule Secret_Stripe_Live_Secret_Key
{
    meta:
        mitre_attack = "T1552.001"
        description = "Stripe live secret key (sk_live_). Publishable pk_live_ keys are meant to be public and are not matched"
    strings:
        $k = /sk_live_[0-9A-Za-z]{24,}/ ascii wide
    condition:
        $k
}

rule Secret_GitHub_Token
{
    meta:
        mitre_attack = "T1552.001"
        description = "GitHub token (ghp_, gho_, ghu_, ghs_, ghr_)"
    strings:
        $k = /gh[pousr]_[A-Za-z0-9]{36}/ ascii wide
    condition:
        $k
}

rule Secret_AI_OpenAI_API_Key
{
    meta:
        mitre_attack = "T1552.001"
        mitre_atlas = "AML.T0055"
        description = "OpenAI API key: project, service-account and admin keys (sk-proj-, sk-svcacct-, sk-admin-) and legacy keys carrying the T3BlbkFJ marker"
    strings:
        $scoped = /sk-(proj|svcacct|admin)-[A-Za-z0-9_\-]{40,}/ ascii wide
        $legacy = /sk-[A-Za-z0-9]{20}T3BlbkFJ[A-Za-z0-9]{20}/ ascii wide
    condition:
        any of them
}

rule Secret_AI_Anthropic_API_Key
{
    meta:
        mitre_attack = "T1552.001"
        mitre_atlas = "AML.T0055"
        description = "Anthropic API or admin key (sk-ant-api03-, sk-ant-admin01-)"
    strings:
        $k = /sk-ant-(api|admin)[0-9]{2}-[A-Za-z0-9_\-]{80,}/ ascii wide
    condition:
        $k
}
