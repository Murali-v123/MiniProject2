"""URL Detector Module.

Analyzes URLs for phishing, spoofing, and malicious patterns using lexical,
structural, and heuristic analysis, alongside machine learning classification.
Strictly performs local static analysis: NEVER contacts or fetches untrusted URLs.
"""

from __future__ import annotations

import os
import re
from typing import Any, Dict, List, Optional
from urllib.parse import parse_qs, urlparse
import joblib


class URLDetector:
    """Detects phishing and malicious indicators in URLs using static analysis."""

    SUSPICIOUS_TLDS = {
        "xyz", "top", "club", "work", "buzz", "country", "kim", "icu",
        "cam", "gq", "cf", "ml", "ga", "fit", "tk", "rest", "support",
        "vip", "cfd", "monster", "sbs", "quest", "click", "biz"
    }

    URL_SHORTENERS = {
        "bit.ly", "tinyurl.com", "t.co", "is.gd", "buff.ly", "ow.ly",
        "cutt.ly", "rb.gy", "rebrand.ly", "adf.ly", "shorturl.at",
        "tiny.cc", "goo.gl", "bit.do", "shorte.st"
    }

    SUSPICIOUS_KEYWORDS = [
        "login", "signin", "sign-in", "log-in", "verify", "verification",
        "security", "secure", "account", "update", "banking", "billing",
        "confirm", "wallet", "authenticate", "auth", "recover", "ebayisapi",
        "webscr", "password", "credential", "suspend", "unlock", "kyc", "seed"
    ]

    TARGET_BRANDS = [
        "paypal", "apple", "microsoft", "google", "amazon", "netflix",
        "chase", "wellsfargo", "bankofamerica", "binance", "coinbase",
        "meta", "facebook", "instagram", "irs", "usps", "fedex", "dhl",
        "hdfc", "paytm", "steam", "discord", "dropbox", "adobe", "spotify"
    ]

    TYPOSQUAT_PATTERNS = [
        r"paypa[1l]", r"amaz[0o]n", r"micr[0o]s[0o]ft", r"g[0o]{2}g[1l]e",
        r"app[1l]e", r"netf[1l]ix", r"faceb[0o]{2}k", r"ch[a4]se"
    ]

    SUSPICIOUS_QUERY_KEYS = {
        "redirect", "url", "next", "return", "returnto", "token",
        "session", "auth", "login", "passwd", "password", "cmd", "seed", "pin", "ssn"
    }

    FEATURE_NAMES = [
        "url_length", "host_length", "path_length", "query_length",
        "dots_in_host", "hyphens_in_host", "is_ip", "is_shortener",
        "at_symbol", "double_slash", "unusual_port", "suspicious_tld",
        "keywords_count", "brands_count", "encoded_chars", "digit_ratio",
        "uses_https", "has_punycode", "has_non_ascii", "suspicious_query_params",
        "has_typosquat"
    ]

    def __init__(self, model_path: Optional[str] = None):
        """Initialize URL detector and attempt loading ML artifact."""
        self.model = None
        self.model_loaded = False
        self.load_error: Optional[str] = None

        default_model = os.path.join(os.path.dirname(__file__), "..", "models", "url_model.pkl")
        self.model_path = model_path or default_model
        self._load_model()

    def _load_model(self) -> None:
        """Load trained URL model if available."""
        if os.path.exists(self.model_path):
            try:
                self.model = joblib.load(self.model_path)
                self.model_loaded = True
                self.load_error = None
            except Exception as e:
                self.model_loaded = False
                self.load_error = f"Error loading URL model: {str(e)}"
        else:
            self.model_loaded = False
            self.load_error = (
                "URL ML model not found. Performing transparent heuristic-based analysis. "
                "Run 'python train_url_model.py' to enable ML URL classification."
            )

    @staticmethod
    def normalize_url(raw_url: str) -> str:
        """Ensure standard scheme and structure for static parsing."""
        trimmed = raw_url.strip()
        if not re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", trimmed):
            trimmed = "http://" + trimmed
        return trimmed

    @classmethod
    def extract_features(cls, url: str) -> Dict[str, Any]:
        """Extract lexical, structural, and character-level features from URL."""
        normalized = cls.normalize_url(url)
        parsed = urlparse(normalized)

        hostname = (parsed.hostname or "").lower()
        path = parsed.path or ""
        query = parsed.query or ""
        try:
            port = parsed.port
        except ValueError:
            port = None
        scheme = parsed.scheme.lower()

        # IP address detection (IPv4 / IPv6)
        ipv4_pattern = r"^(?:\d{1,3}\.){3}\d{1,3}$"
        is_ip = bool(re.match(ipv4_pattern, hostname)) or (":" in hostname and hostname.startswith("["))

        # Shortener check (including subdomains like www.bit.ly)
        is_shortener = hostname in cls.URL_SHORTENERS or any(
            hostname.endswith("." + s) for s in cls.URL_SHORTENERS
        )

        # Subdomain / Dot analysis
        dots_in_host = hostname.count(".")
        subdomain_count = max(0, dots_in_host - 1) if not is_ip else 0

        # Length features
        url_len = len(url)
        host_len = len(hostname)
        path_len = len(path)
        query_len = len(query)

        # Special characters & obfuscation
        at_symbol_present = "@" in url
        hyphens_in_host = hostname.count("-")
        double_slash_path = "//" in path

        # Punycode / IDN homograph & non-ASCII checks
        has_punycode = "xn--" in hostname
        has_non_ascii = any(ord(ch) > 127 for ch in url)

        # Non-standard ports
        is_unusual_port = port is not None and port not in (80, 443)

        # TLD check
        tld = hostname.split(".")[-1] if "." in hostname else ""
        has_suspicious_tld = tld in cls.SUSPICIOUS_TLDS

        # Keyword checks in hostname, path, or query
        combined_text = f"{hostname} {path} {query}".lower()
        found_keywords = [kw for kw in cls.SUSPICIOUS_KEYWORDS if kw in combined_text]

        # Suspicious query parameters
        parsed_qs = parse_qs(query, keep_blank_values=True)
        suspicious_q_keys = [k for k in parsed_qs.keys() if k.lower() in cls.SUSPICIOUS_QUERY_KEYS]

        # Brand spoofing checks (handles multi-part TLDs like .co.uk)
        found_brands = []
        parts = hostname.split(".")
        reg_label = parts[-3] if (len(parts) >= 3 and parts[-2] in {"co", "com", "org", "gov", "ac"}) else (
            parts[-2] if len(parts) >= 2 else ""
        )
        for brand in cls.TARGET_BRANDS:
            if brand in hostname:
                if reg_label == brand:
                    continue
                found_brands.append(brand)

        # Typosquatting / leetspeak check
        has_typosquat = False
        for pat in cls.TYPOSQUAT_PATTERNS:
            if re.search(pat, hostname):
                # Exclude exact genuine brand names
                if not any(b == reg_label for b in cls.TARGET_BRANDS):
                    has_typosquat = True
                    break

        # Percent-encoded characters
        encoded_chars = len(re.findall(r"%[0-9a-fA-F]{2}", url))

        # Digits in host
        digits_in_host = sum(c.isdigit() for c in hostname)
        digit_ratio_host = round(digits_in_host / max(1, host_len), 3)

        return {
            "normalized_url": normalized,
            "scheme": scheme,
            "hostname": hostname,
            "path": path,
            "query": query,
            "port": port,
            "url_length": url_len,
            "host_length": host_len,
            "path_length": path_len,
            "query_length": query_len,
            "is_ip": is_ip,
            "is_shortener": is_shortener,
            "dots_in_host": dots_in_host,
            "subdomain_count": subdomain_count,
            "at_symbol_present": at_symbol_present,
            "hyphens_in_host": hyphens_in_host,
            "double_slash_path": double_slash_path,
            "is_unusual_port": is_unusual_port,
            "tld": tld,
            "has_suspicious_tld": has_suspicious_tld,
            "found_keywords": found_keywords,
            "found_brands": found_brands,
            "encoded_chars": encoded_chars,
            "digits_in_host": digits_in_host,
            "digit_ratio_host": digit_ratio_host,
            "uses_https": scheme == "https",
            "has_punycode": has_punycode,
            "has_non_ascii": has_non_ascii,
            "suspicious_query_params": suspicious_q_keys,
            "has_typosquat": has_typosquat,
        }

    @classmethod
    def feature_vector(cls, features: Dict[str, Any]) -> List[float]:
        """Convert features dictionary to numeric vector for machine learning."""
        return [
            float(features["url_length"]),
            float(features["host_length"]),
            float(features["path_length"]),
            float(features["query_length"]),
            float(features["dots_in_host"]),
            float(features["hyphens_in_host"]),
            float(1 if features["is_ip"] else 0),
            float(1 if features["is_shortener"] else 0),
            float(1 if features["at_symbol_present"] else 0),
            float(1 if features["double_slash_path"] else 0),
            float(1 if features["is_unusual_port"] else 0),
            float(1 if features["has_suspicious_tld"] else 0),
            float(len(features["found_keywords"])),
            float(len(features["found_brands"])),
            float(features["encoded_chars"]),
            float(features["digit_ratio_host"]),
            float(1 if features["uses_https"] else 0),
            float(1 if features["has_punycode"] else 0),
            float(1 if features["has_non_ascii"] else 0),
            float(len(features["suspicious_query_params"])),
            float(1 if features["has_typosquat"] else 0),
        ]

    @staticmethod
    def _build_explanation(
        verdict: str,
        risk_score: int,
        indicators: List[Dict[str, str]],
        phishing_prob: Optional[float],
    ) -> str:
        """Build a grounded explanation from actual model probability and lexical indicators."""
        reasons = [ind["category"].lower() for ind in indicators if ind["severity"] in ("high", "medium")]
        if reasons:
            ind_clause = f"Triggered lexical/structural signals: {', '.join(reasons[:4])}."
        else:
            ind_clause = "No deceptive structural or domain-spoofing patterns were triggered."

        if phishing_prob is not None:
            ml_clause = f"The URL ML classifier estimated a {round(phishing_prob * 100, 1)}% phishing probability."
        else:
            ml_clause = "Analysis used static lexical heuristics (ML model unavailable)."

        return f"{verdict} (Risk Score: {risk_score}/100): {ml_clause} {ind_clause}"

    def analyze(self, raw_url: str) -> Dict[str, Any]:
        """Analyze a target URL statically and generate security indicators and risk assessment."""
        if not raw_url or not isinstance(raw_url, str) or len(raw_url.strip()) < 3:
            return {
                "status": "Unable to Analyze",
                "verdict": "Invalid",
                "verdict_detail": "Invalid or empty URL.",
                "risk_score": 0,
                "risk_level": "Unknown",
                "confidence_score": None,
                "confidence_percentage": None,
                "model_confidence": None,
                "phishing_probability": None,
                "analysis_type": "Static URL Parser",
                "model_available": self.model_loaded,
                "indicators": [],
                "explanation": "Submitted URL was empty or malformed.",
                "recommendation": "Please enter a valid web address (e.g. example.com or https://site.org/path).",
                "features": {},
            }

        url = raw_url.strip()
        features = self.extract_features(url)
        if not features["hostname"]:
            return {
                "status": "Unable to Analyze",
                "verdict": "Invalid",
                "verdict_detail": "Could not extract a valid hostname from the URL.",
                "risk_score": 0,
                "risk_level": "Unknown",
                "confidence_score": None,
                "confidence_percentage": None,
                "model_confidence": None,
                "phishing_probability": None,
                "analysis_type": "Static URL Parser",
                "model_available": self.model_loaded,
                "indicators": [],
                "explanation": "No valid hostname could be parsed from the provided string.",
                "recommendation": "Check the URL syntax and ensure it contains a valid domain or IP address.",
                "features": {},
            }

        indicators: List[Dict[str, str]] = []

        if features["is_ip"]:
            indicators.append({
                "category": "Direct IP Address Host",
                "severity": "high",
                "detail": f"Host '{features['hostname']}' uses a raw IP address instead of a registered domain name."
            })

        if features["is_shortener"]:
            indicators.append({
                "category": "URL Shortener Service",
                "severity": "medium",
                "detail": f"Hostname '{features['hostname']}' is a known URL shortener that conceals the final destination."
            })

        if features["at_symbol_present"]:
            indicators.append({
                "category": "Embedded User-Info (@) Symbol",
                "severity": "high",
                "detail": "URL contains '@', which browsers treat as userinfo to disguise the true destination host."
            })

        if features["has_punycode"] or features["has_non_ascii"]:
            indicators.append({
                "category": "Unicode / Punycode Homograph Risk",
                "severity": "high",
                "detail": "URL contains Punycode (xn--) or non-ASCII characters that may mimic legitimate brand characters."
            })

        if features["has_typosquat"]:
            indicators.append({
                "category": "Lookalike / Typosquatted Domain",
                "severity": "high",
                "detail": f"Hostname '{features['hostname']}' uses character substitution resembling a well-known brand."
            })

        if features["subdomain_count"] >= 3:
            indicators.append({
                "category": "Excessive Subdomains",
                "severity": "medium",
                "detail": f"Detected {features['subdomain_count']} subdomain levels, often used to mimic trusted organizations."
            })

        if features["url_length"] > 75:
            indicators.append({
                "category": "Abnormally Long URL",
                "severity": "medium",
                "detail": f"URL length is {features['url_length']} characters (> 75), which can obscure malicious payloads."
            })

        if features["is_unusual_port"]:
            indicators.append({
                "category": "Non-Standard Web Port",
                "severity": "high",
                "detail": f"Target specifies non-standard port :{features['port']} instead of standard ports 80 or 443."
            })

        if features["has_suspicious_tld"]:
            indicators.append({
                "category": "High-Risk Top-Level Domain (TLD)",
                "severity": "medium",
                "detail": f"Domain ends with '.{features['tld']}', a TLD frequently associated with phishing abuse."
            })

        if features["found_brands"]:
            indicators.append({
                "category": "Brand Name In Subdomain / Host",
                "severity": "high",
                "detail": f"Target references known brand(s) ({', '.join(features['found_brands'])}) outside the primary registered domain."
            })

        if features["found_keywords"]:
            indicators.append({
                "category": "Credential / Phishing Keywords",
                "severity": "medium",
                "detail": f"Contains security-sensitive keywords: {', '.join(features['found_keywords'][:4])}."
            })

        if features["suspicious_query_params"]:
            indicators.append({
                "category": "Suspicious Query Parameters",
                "severity": "medium",
                "detail": f"Contains sensitive query parameters ({', '.join(features['suspicious_query_params'][:4])}) often used in credential capture or open redirects."
            })

        if features["encoded_chars"] >= 3:
            indicators.append({
                "category": "Percent-Encoded Obfuscation",
                "severity": "medium",
                "detail": f"URL contains {features['encoded_chars']} percent-encoded sequences, which can disguise malicious paths."
            })

        if features["hyphens_in_host"] >= 2:
            indicators.append({
                "category": "Multiple Hyphens in Domain",
                "severity": "low",
                "detail": f"Domain contains {features['hyphens_in_host']} hyphens, common in deceptive lookalike domains."
            })

        if features["double_slash_path"]:
            indicators.append({
                "category": "Open Redirect / Double Slash",
                "severity": "medium",
                "detail": "Path contains '//', frequently used to exploit open redirection vulnerabilities."
            })

        if features["uses_https"]:
            indicators.append({
                "category": "HTTPS Transport Protocol",
                "severity": "info",
                "detail": "Uses HTTPS encryption. Note: HTTPS only secures transit; phishing sites also obtain SSL certificates."
            })
        else:
            indicators.append({
                "category": "Insecure HTTP Protocol",
                "severity": "medium",
                "detail": "URL uses unencrypted HTTP. Data sent over this connection can be intercepted in transit."
            })

        high_count = sum(1 for ind in indicators if ind["severity"] == "high")
        med_count = sum(1 for ind in indicators if ind["severity"] == "medium")
        low_count = sum(1 for ind in indicators if ind["severity"] == "low")
        heuristic_score = min(75, high_count * 26 + med_count * 12 + low_count * 4)

        ml_pred = None
        ml_conf = None
        phishing_prob = None

        if self.model_loaded and self.model is not None:
            try:
                vec = [self.feature_vector(features)]
                pred = self.model.predict(vec)[0]
                ml_pred = int(pred)
                if hasattr(self.model, "predict_proba"):
                    probs = self.model.predict_proba(vec)[0]
                    ml_conf = float(probs[ml_pred])
                    phishing_prob = float(probs[1])
                else:
                    phishing_prob = 0.85 if ml_pred == 1 else 0.15
                    ml_conf = phishing_prob if ml_pred == 1 else (1.0 - phishing_prob)
            except Exception as e:
                ml_pred = None
                ml_conf = None
                phishing_prob = None
                indicators.append({
                    "category": "ML Inference Error",
                    "severity": "low",
                    "detail": f"URL ML model failed to infer: {str(e)}"
                })

        if phishing_prob is not None:
            raw_score = phishing_prob * 60.0 + heuristic_score * 0.75
            if high_count >= 1 and raw_score < 55:
                raw_score = 55.0 + min(25.0, high_count * 10.0)
            if high_count == 0 and med_count == 0 and phishing_prob < 0.35:
                raw_score = min(raw_score, 25.0)
        else:
            raw_score = min(100.0, high_count * 34.0 + med_count * 16.0 + low_count * 5.0)

        risk_score = int(round(max(0.0, min(100.0, raw_score))))

        if risk_score >= 65:
            verdict = "Likely Phishing"
            risk_level = "High"
            status = "Likely Phishing / Suspicious"
            verdict_detail = "High-risk deceptive URL characteristics detected"
        elif risk_score >= 30:
            verdict = "Suspicious"
            risk_level = "Medium"
            status = "Likely Phishing / Suspicious"
            verdict_detail = "Suspicious URL structure or lexical indicators found"
        else:
            verdict = "Safe"
            risk_level = "Low"
            status = "No Strong Phishing Indicators Found"
            verdict_detail = "URL structure aligns with standard conventions"

        explanation = self._build_explanation(verdict, risk_score, indicators, phishing_prob)

        if risk_level == "High":
            recommendation = (
                "Do NOT visit this link or input passwords, tokens, or financial details. "
                "The address displays high-risk phishing or evasion patterns."
            )
        elif risk_level == "Medium":
            recommendation = (
                "Exercise high caution. Verify whether this URL matches the organization's official domain name before proceeding."
            )
        else:
            recommendation = (
                "No critical red flags observed in static lexical features. "
                "Remember that newly registered domains or compromised legitimate sites can still host phishing pages."
            )

        conf_pct = round(ml_conf * 100, 1) if ml_conf is not None else None

        return {
            "status": status,
            "verdict": verdict,
            "verdict_detail": verdict_detail,
            "risk_score": risk_score,
            "risk_level": risk_level,
            "confidence_score": round(ml_conf, 4) if ml_conf is not None else None,
            "confidence_percentage": conf_pct,
            "model_confidence": round(ml_conf, 4) if ml_conf is not None else None,
            "phishing_probability": round(phishing_prob, 4) if phishing_prob is not None else None,
            "model_available": self.model_loaded,
            "analysis_type": "Hybrid (URL ML Classifier + Lexical Rules)" if self.model_loaded else "Heuristic Lexical Analysis",
            "indicators": indicators,
            "explanation": explanation,
            "recommendation": recommendation,
            "features": {
                "hostname": features["hostname"],
                "protocol": features["scheme"].upper(),
                "url_length": features["url_length"],
                "is_ip_host": features["is_ip"],
                "subdomain_depth": features["subdomain_count"],
                "suspicious_tld": features["has_suspicious_tld"],
                "has_punycode": features["has_punycode"],
                "encoded_chars": features["encoded_chars"],
            },
        }
