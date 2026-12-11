"""Message Detector Module.

Analyzes emails, SMS, and general text messages for phishing, smishing,
and social engineering indicators using machine learning (TF-IDF + Classifier)
combined with cybersecurity heuristic pattern detection and explainable risk scoring.
"""

from __future__ import annotations

import os
import re
from typing import Any, Dict, List, Optional
import joblib


class MessageDetector:
    """Detects phishing in emails, SMS, and text messages."""

    URGENCY_PATTERNS = [
        r"\b(?:immediate(?:ly)?|urgent(?:ly)?|action required|suspended?|within \d+ hours?|account limited|terminated?|unauthorized access|warning|critical|expire[ds]?|deactivat(?:e|ed|ion))\b",
        r"\b(?:act now|time sensitive|final notice|final reminder|account will be deleted|security breach|locked out|legal action|disconnected tonight)\b",
    ]

    CREDENTIAL_PATTERNS = [
        r"\b(?:confirm|verify|update|validate|restore|re-?activate|re-?authenticate)\s+(?:your\s+)?(?:account|identity|password|pin|cvv|security code|ssn|pan|aadhaar|kyc|credentials|billing|access|card)\b",
        r"\b(?:click (?:here|below|this link)|log-?in (?:to|at)|sign-?in (?:to|with)|enter your (?:password|credentials|pin|ssn|seed phrase))\b",
    ]

    OTP_THEFT_PATTERNS = [
        r"\b(?:reply|send|share|enter|provide|confirm)\b.{0,35}\b(?:otp|one-?time (?:code|passcode|password)|verification code|6-digit code|2fa|mfa|backup codes?|seed phrase)\b",
        r"\b(?:otp|one-?time (?:code|passcode)|verification code|pin)\b.{0,35}\b(?:at http|to cancel|to stop|to block|to keep your account)\b",
    ]

    BENIGN_OTP_NOTICE = re.compile(
        r"\b(?:do not|never)\s+share\s+(?:this\s+)?(?:code|otp|passcode|pin)\b",
        re.IGNORECASE,
    )

    FINANCIAL_PRIZE_PATTERNS = [
        r"\b(?:won|winner|lottery|e-lottery|sweepstakes|giveaway|claim (?:your )?(?:prize|cash|reward|refund|gift card|voucher)|congratulations!|selected (?:as the winner|for))\b",
        r"\b(?:\$\d+[\d,]*|\d+\s*(?:usd|dollars|eur|gbp))\s*(?:refund|bonus|grant|prize|waiting for you|reward)\b",
        r"\b(?:wire transfer|crypto(?:currency)?|bitcoin|btc|eth|gift card|western union|cashapp|venmo|zelle|escrow wallet|starter kit fee|processing fee)\b",
        r"\b(?:unpaid invoice|payment overdue|tax refund|irs|unpaid toll|late penalty|unpaid taxes)\b",
    ]

    DELIVERY_SCAM_PATTERNS = [
        r"\b(?:parcel|package|shipment|delivery)\b.{0,45}\b(?:on hold|customs|redelivery|incomplete address|missing house number|fee|tracking)\b",
    ]

    IMPERSONATION_PATTERNS = [
        r"\b(?:paypal|apple|microsoft|google|amazon|netflix|chase|wells fargo|bank of america|citibank|hdfc|sbi|paytm|geek squad|mcafee|norton|dhl|fedex|ups|usps|royal mail|docusign|coinbase|binance|steam|discord|instagram|meta)\b",
        r"\b(?:it (?:desk|support|department)|security department|fraud (?:alert|agent|prevention)|customer support|helpdesk|system administrator|ceo request|payroll department)\b",
    ]

    SUSPICIOUS_TLDS = {
        "xyz", "top", "club", "work", "buzz", "country", "kim", "icu",
        "cam", "gq", "cf", "ml", "ga", "fit", "tk", "rest", "support",
        "vip", "cfd", "monster", "sbs", "quest", "click", "biz"
    }

    LINK_REGEX = re.compile(
        r"https?://(?:www\.)?[-a-zA-Z0-9@:%._+~#=]{1,256}\.[a-zA-Z0-9()]{1,6}\b(?:[-a-zA-Z0-9()@:%_+.~#?&/=]*)",
        re.IGNORECASE,
    )
    SHORTENER_DOMAINS = {
        "bit.ly", "tinyurl.com", "t.co", "is.gd", "buff.ly", "ow.ly",
        "cutt.ly", "rb.gy", "rebrand.ly", "adf.ly", "shorturl.at", "tiny.cc"
    }

    def __init__(self, model_path: Optional[str] = None, vectorizer_path: Optional[str] = None):
        """Initialize the message detector, loading model artifacts if present."""
        self.model = None
        self.vectorizer = None
        self.model_loaded = False
        self.load_error: Optional[str] = None

        default_model = os.path.join(os.path.dirname(__file__), "..", "models", "message_model.pkl")
        default_vect = os.path.join(os.path.dirname(__file__), "..", "models", "message_vectorizer.pkl")

        self.model_path = model_path or default_model
        self.vectorizer_path = vectorizer_path or default_vect
        self._load_model()

    def _load_model(self) -> None:
        """Attempt to load trained artifacts from disk."""
        if os.path.exists(self.model_path) and os.path.exists(self.vectorizer_path):
            try:
                self.model = joblib.load(self.model_path)
                self.vectorizer = joblib.load(self.vectorizer_path)
                self.model_loaded = True
                self.load_error = None
            except Exception as e:
                self.model_loaded = False
                self.load_error = f"Error loading model artifacts: {str(e)}"
        else:
            self.model_loaded = False
            self.load_error = (
                "Model artifacts not found. System is operating in rule-based heuristic mode. "
                "Run 'python train_message_model.py' to enable full ML classification."
            )

    @staticmethod
    def preprocess_text(text: str) -> str:
        """Clean and normalize raw text for ML vectorization."""
        if not text or not isinstance(text, str):
            return ""
        # Strip invisible zero-width characters used to evade filters
        cleaned = re.sub(r"[\u200b-\u200f\ufeff]", "", text)
        # Normalize URLs, emails, and currency for better TF-IDF generalization
        cleaned = re.sub(r"https?://\S+", " URL_TOKEN ", cleaned, flags=re.IGNORECASE)
        cleaned = re.sub(r"\b[\w.+-]+@[\w-]+\.[\w.-]+\b", " EMAIL_TOKEN ", cleaned)
        cleaned = re.sub(r"[$€£₹]\s?\d[\d,.]*", " MONEY_TOKEN ", cleaned)
        cleaned = re.sub(r"\s+", " ", cleaned).strip()
        return cleaned

    def extract_heuristic_indicators(self, text: str) -> List[Dict[str, str]]:
        """Identify human-readable security indicators present in the message."""
        indicators: List[Dict[str, str]] = []
        lower_text = re.sub(r"[\u200b-\u200f\ufeff]", "", text).lower()

        # 1. Urgency & Coercion
        for pattern in self.URGENCY_PATTERNS:
            match = re.search(pattern, lower_text, re.IGNORECASE)
            if match:
                indicators.append({
                    "category": "High Urgency & Coercion",
                    "severity": "high",
                    "detail": f"Contains urgent pressure phrase: '{match.group(0)}'. Attackers use artificial deadlines to bypass critical thinking."
                })
                break

        # 2. Credential / Identity Harvesting
        for pattern in self.CREDENTIAL_PATTERNS:
            match = re.search(pattern, lower_text, re.IGNORECASE)
            if match:
                indicators.append({
                    "category": "Credential / Identity Request",
                    "severity": "high",
                    "detail": f"Prompts for credentials, verification, or login actions: '{match.group(0)}'."
                })
                break

        # 3. OTP / 2FA Theft (ignoring benign 'do not share' notices without links)
        has_benign_otp = bool(self.BENIGN_OTP_NOTICE.search(lower_text))
        links = self.LINK_REGEX.findall(text)
        if not (has_benign_otp and not links):
            for pattern in self.OTP_THEFT_PATTERNS:
                match = re.search(pattern, lower_text, re.IGNORECASE)
                if match:
                    indicators.append({
                        "category": "OTP / 2FA Social Engineering",
                        "severity": "high",
                        "detail": f"Attempts to harvest or redirect a one-time passcode/PIN: '{match.group(0)}'."
                    })
                    break

        # 4. Financial Bait / Prize / Payment Scams
        for pattern in self.FINANCIAL_PRIZE_PATTERNS:
            match = re.search(pattern, lower_text, re.IGNORECASE)
            if match:
                indicators.append({
                    "category": "Financial / Prize Hook",
                    "severity": "medium",
                    "detail": f"Mentions winnings, refunds, crypto, gift cards, or urgent payments: '{match.group(0)}'."
                })
                break

        # 5. Delivery / Customs Scams
        for pattern in self.DELIVERY_SCAM_PATTERNS:
            match = re.search(pattern, lower_text, re.IGNORECASE)
            if match:
                indicators.append({
                    "category": "Delivery / Customs Lure",
                    "severity": "medium",
                    "detail": f"Uses parcel hold or customs fee pretext: '{match.group(0)}'."
                })
                break

        # 6. Brand / Authority Impersonation
        for pattern in self.IMPERSONATION_PATTERNS:
            match = re.search(pattern, lower_text, re.IGNORECASE)
            if match:
                indicators.append({
                    "category": "Brand / Authority Impersonation",
                    "severity": "medium",
                    "detail": f"References a high-profile brand or support authority: '{match.group(0)}'."
                })
                break

        # 7. Embedded Links
        if links:
            shorteners_found = []
            ip_links = []
            suspicious_tld_links = []
            for link in links:
                link_lower = link.lower()
                for s in self.SHORTENER_DOMAINS:
                    if f"//{s}/" in link_lower or f"//{s}" == link_lower or f".{s}/" in link_lower:
                        shorteners_found.append(s)
                if re.search(r"https?://\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}", link_lower):
                    ip_links.append(link)
                host_match = re.search(r"https?://([^/:]+)", link_lower)
                if host_match:
                    tld = host_match.group(1).split(".")[-1]
                    if tld in self.SUSPICIOUS_TLDS:
                        suspicious_tld_links.append(tld)

            if shorteners_found:
                indicators.append({
                    "category": "Obfuscated Link",
                    "severity": "high",
                    "detail": f"Contains shortened link domain ({', '.join(sorted(set(shorteners_found)))}), concealing the true destination."
                })
            if ip_links:
                indicators.append({
                    "category": "Direct IP Link",
                    "severity": "high",
                    "detail": "Contains a direct numerical IP link instead of a registered domain name."
                })
            if suspicious_tld_links:
                indicators.append({
                    "category": "High-Risk Link Domain",
                    "severity": "high",
                    "detail": f"Contains link with high-risk TLD (.{', .'.join(sorted(set(suspicious_tld_links)))}) commonly abused in phishing."
                })
            if not shorteners_found and not ip_links and not suspicious_tld_links:
                indicators.append({
                    "category": "Embedded Hyperlink",
                    "severity": "low",
                    "detail": f"Contains {len(links)} external hyperlink(s). Always inspect target URLs independently."
                })

        return indicators

    @staticmethod
    def _build_explanation(
        verdict: str,
        risk_score: int,
        indicators: List[Dict[str, str]],
        phishing_prob: Optional[float],
    ) -> str:
        """Construct a grounded explanation based strictly on model output and detected indicators."""
        reasons = [ind["category"].lower() for ind in indicators if ind["severity"] in ("high", "medium")]
        if reasons:
            reason_text = ", ".join(reasons[:4])
            ind_clause = f"Detected risk signals include: {reason_text}."
        else:
            ind_clause = "No strong social-engineering or malicious link patterns were triggered."

        if phishing_prob is not None:
            ml_pct = round(phishing_prob * 100, 1)
            ml_clause = f"The ML text classifier estimated a {ml_pct}% phishing probability."
        else:
            ml_clause = "Analysis relied on rule-based heuristics (ML model unavailable)."

        return f"{verdict} (Risk Score: {risk_score}/100): {ml_clause} {ind_clause}"

    def analyze(self, text: str, mode: str = "text", subject: Optional[str] = None) -> Dict[str, Any]:
        """Analyze message content (Email, SMS, or Text) for phishing characteristics."""
        full_text = text or ""
        if mode == "email" and subject and subject.strip():
            full_text = f"Subject: {subject.strip()}\n\n{full_text}"

        cleaned_text = self.preprocess_text(full_text)

        if not cleaned_text or len(cleaned_text.strip()) < 3:
            return {
                "status": "Unable to Analyze",
                "verdict": "Invalid",
                "verdict_detail": "Invalid or empty input text.",
                "risk_score": 0,
                "risk_level": "Unknown",
                "confidence_score": None,
                "confidence_percentage": None,
                "model_confidence": None,
                "phishing_probability": None,
                "model_available": self.model_loaded,
                "analysis_type": "Input Validation",
                "indicators": [],
                "explanation": "Input was empty or too short to evaluate.",
                "recommendation": "Please provide a valid message or email body with at least a few words to evaluate.",
                "mode": mode,
                "word_count": 0,
            }

        indicators = self.extract_heuristic_indicators(full_text)
        num_high = sum(1 for ind in indicators if ind["severity"] == "high")
        num_med = sum(1 for ind in indicators if ind["severity"] == "medium")
        num_low = sum(1 for ind in indicators if ind["severity"] == "low")

        heuristic_score = min(75, num_high * 24 + num_med * 12 + num_low * 4)

        ml_prediction = None
        ml_confidence = None
        phishing_prob = None

        if self.model_loaded and self.model is not None and self.vectorizer is not None:
            try:
                features = self.vectorizer.transform([cleaned_text])
                pred = self.model.predict(features)[0]
                ml_prediction = int(pred)

                if hasattr(self.model, "predict_proba"):
                    probs = self.model.predict_proba(features)[0]
                    ml_confidence = float(probs[ml_prediction])
                    phishing_prob = float(probs[1])
                else:
                    phishing_prob = 0.85 if ml_prediction == 1 else 0.15
                    ml_confidence = phishing_prob if ml_prediction == 1 else (1.0 - phishing_prob)
            except Exception as e:
                ml_prediction = None
                ml_confidence = None
                phishing_prob = None
                indicators.append({
                    "category": "ML Processing Error",
                    "severity": "low",
                    "detail": f"Model inference fell back to heuristics: {str(e)}"
                })

        # Compute calibrated 0-100 risk_score combining ML probability and heuristic severity
        has_benign_otp = bool(self.BENIGN_OTP_NOTICE.search(full_text))
        has_links = bool(self.LINK_REGEX.search(full_text))
        if phishing_prob is not None:
            raw_score = phishing_prob * 60.0 + heuristic_score * 0.75
            if num_high >= 2 and raw_score < 65:
                raw_score = 65.0
            elif has_benign_otp and not has_links and num_high == 0:
                raw_score = min(raw_score, 22.0)
            elif num_high == 0 and num_med == 0 and phishing_prob < 0.35:
                raw_score = min(raw_score, 25.0)
        else:
            raw_score = min(100.0, num_high * 32.0 + num_med * 18.0 + num_low * 6.0)

        risk_score = int(round(max(0.0, min(100.0, raw_score))))

        # 3-tier verdict and backward-compatible status
        if risk_score >= 65:
            verdict = "Likely Phishing"
            risk_level = "High"
            status = "Likely Phishing / Suspicious"
            verdict_detail = "High-confidence phishing or social engineering indicators detected"
        elif risk_score >= 30:
            verdict = "Suspicious"
            risk_level = "Medium"
            status = "Likely Phishing / Suspicious"
            verdict_detail = "Suspicious social engineering patterns detected"
        else:
            verdict = "Safe"
            risk_level = "Low"
            status = "No Strong Phishing Indicators Found"
            verdict_detail = "Appears standard and legitimate"

        explanation = self._build_explanation(verdict, risk_score, indicators, phishing_prob)

        if risk_level == "High":
            recommendation = (
                "Do NOT click any links, open attachments, or reply to this message. "
                "Never share passwords, 2FA codes, or financial details. Verify directly with the sender through an official channel."
            )
        elif risk_level == "Medium":
            recommendation = (
                "Exercise caution. This message exhibits suspicious social engineering patterns. "
                "Inspect any links carefully and verify the sender's identity using a known, trusted contact."
            )
        else:
            recommendation = (
                "No strong phishing indicators detected. However, always verify unknown senders and unexpected requests. "
                "Automated analysis is preliminary and not a guarantee of safety."
            )

        conf_pct = round(ml_confidence * 100, 1) if ml_confidence is not None else None

        return {
            "status": status,
            "verdict": verdict,
            "verdict_detail": verdict_detail,
            "risk_score": risk_score,
            "risk_level": risk_level,
            "confidence_score": round(ml_confidence, 4) if ml_confidence is not None else None,
            "confidence_percentage": conf_pct,
            "model_confidence": round(ml_confidence, 4) if ml_confidence is not None else None,
            "phishing_probability": round(phishing_prob, 4) if phishing_prob is not None else None,
            "model_available": self.model_loaded,
            "analysis_type": "Hybrid (Machine Learning + Heuristics)" if self.model_loaded else "Heuristic Rule-Based",
            "indicators": indicators,
            "explanation": explanation,
            "recommendation": recommendation,
            "mode": mode,
            "word_count": len(full_text.split()),
        }
