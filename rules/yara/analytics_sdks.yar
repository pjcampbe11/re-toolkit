/*
  analytics_sdks.yar - third-party analytics, attribution, ads and crash SDKs, found by
  the endpoints they report to.

  Pair this with the capture: a host that shows up in the capture AND matches one of
  these rules is an SDK sending data, and the code to look at is usually the SDK's
  init call in the app, not the request itself (the SDK builds that).

  Matching the endpoint string means the SDK is bundled. It doesn't prove it's
  initialised or what it sends; the capture answers that.
*/

rule SDK_Google_Firebase_Analytics
{
    meta:
        description = "Firebase / Google Analytics for apps"
        category = "analytics"
    strings:
        $a = "app-measurement.com" ascii wide nocase
        $b = "firebase-settings.crashlytics.com" ascii wide nocase
    condition:
        any of them
}

rule SDK_Google_Analytics_Web
{
    meta:
        description = "Google Analytics (web / Electron)"
        category = "analytics"
    strings:
        $a = "google-analytics.com" ascii wide nocase
        $b = "googletagmanager.com" ascii wide nocase
    condition:
        any of them
}

rule SDK_Meta_Facebook
{
    meta:
        description = "Meta / Facebook SDK (Graph API)"
        category = "ads-attribution"
    strings:
        $a = "graph.facebook.com" ascii wide nocase
    condition:
        $a
}

rule SDK_Mixpanel
{
    meta:
        description = "Mixpanel"
        category = "analytics"
    strings:
        $a = "api.mixpanel.com" ascii wide nocase
        $b = "api-js.mixpanel.com" ascii wide nocase
    condition:
        any of them
}

rule SDK_Amplitude
{
    meta:
        description = "Amplitude"
        category = "analytics"
    strings:
        $a = "api2.amplitude.com" ascii wide nocase
        $b = "api.amplitude.com" ascii wide nocase
    condition:
        any of them
}

rule SDK_Segment
{
    meta:
        description = "Segment"
        category = "analytics"
    strings:
        $a = "api.segment.io" ascii wide nocase
        $b = "cdn.segment.com" ascii wide nocase
    condition:
        any of them
}

rule SDK_AppsFlyer
{
    meta:
        description = "AppsFlyer"
        category = "ads-attribution"
    strings:
        $a = "appsflyer.com" ascii wide nocase
    condition:
        $a
}

rule SDK_Adjust
{
    meta:
        description = "Adjust"
        category = "ads-attribution"
    strings:
        $a = "app.adjust.com" ascii wide nocase
    condition:
        $a
}

rule SDK_Branch
{
    meta:
        description = "Branch"
        category = "ads-attribution"
    strings:
        $a = "api2.branch.io" ascii wide nocase
        $b = "api.branch.io" ascii wide nocase
    condition:
        any of them
}

rule SDK_Sentry
{
    meta:
        description = "Sentry crash and error reporting"
        category = "crash"
    strings:
        $a = "ingest.sentry.io" ascii wide nocase
        $b = "ingest.us.sentry.io" ascii wide nocase
    condition:
        any of them
}

rule SDK_Bugsnag
{
    meta:
        description = "Bugsnag crash reporting"
        category = "crash"
    strings:
        $a = "notify.bugsnag.com" ascii wide nocase
        $b = "sessions.bugsnag.com" ascii wide nocase
    condition:
        any of them
}

rule SDK_Datadog_RUM
{
    meta:
        description = "Datadog RUM / browser and mobile intake"
        category = "analytics"
    strings:
        $a = "browser-intake-datadoghq.com" ascii wide nocase
    condition:
        $a
}

rule SDK_OneSignal
{
    meta:
        description = "OneSignal push"
        category = "push"
    strings:
        $a = "onesignal.com" ascii wide nocase
    condition:
        $a
}
