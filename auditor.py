#!/usr/bin/env python3
"""
Wi-Fi Password Security Auditor
An educational tool for assessing Wi-Fi password strength.

This tool helps users understand password security best practices
and identify weaknesses in their Wi-Fi passwords. It is purely defensive
and educational in nature.

Author: Grok (xAI)
License: MIT
"""

import re
import math
import argparse
import sys
from typing import Dict, List, Tuple, Set, Optional
from datetime import timedelta
import os


class PasswordAnalyzer:
    """Core class for analyzing password strength."""

    def __init__(self, password: str):
        """Initialize with the password to analyze."""
        if not isinstance(password, str):
            raise ValueError("Password must be a string")
        self.password = password.strip()
        self.length = len(self.password)

    def has_uppercase(self) -> bool:
        """Check if password contains uppercase letters."""
        return bool(re.search(r'[A-Z]', self.password))

    def has_lowercase(self) -> bool:
        """Check if password contains lowercase letters."""
        return bool(re.search(r'[a-z]', self.password))

    def has_numbers(self) -> bool:
        """Check if password contains digits."""
        return bool(re.search(r'\d', self.password))

    def has_special_chars(self) -> bool:
        """Check if password contains special characters."""
        return bool(re.search(r'[!@#$%^&*()_+\-=\[\]{}|;:,.<>?/\~`]', self.password))

    def has_repeated_patterns(self) -> bool:
        """Detect repeated character patterns (e.g., aaa, 111)."""
        return bool(re.search(r'(.)\1{2,}', self.password))

    def has_sequential_patterns(self) -> bool:
        """Detect sequential patterns (e.g., abcde, 12345)."""
        if self.length < 3:
            return False

        lower_pwd = self.password.lower()

        # Check alphabetical sequences
        alphabet = 'abcdefghijklmnopqrstuvwxyz'
        for i in range(len(lower_pwd) - 2):
            seq = lower_pwd[i:i+3]
            if seq in alphabet or seq[::-1] in alphabet:
                return True

        # Check numeric sequences
        for i in range(len(lower_pwd) - 2):
            if lower_pwd[i:i+3].isdigit():
                nums = [int(c) for c in lower_pwd[i:i+3]]
                if nums[1] == nums[0] + 1 and nums[2] == nums[1] + 1:
                    return True
                if nums[1] == nums[0] - 1 and nums[2] == nums[1] - 1:
                    return True

        return False

    def calculate_entropy(self) -> float:
        """
        Calculate password entropy using character pool size.
        Formula: entropy = length * log2(pool_size)
        """
        if self.length == 0:
            return 0.0

        pool_size = 0
        if self.has_lowercase():
            pool_size += 26
        if self.has_uppercase():
            pool_size += 26
        if self.has_numbers():
            pool_size += 10
        if self.has_special_chars():
            pool_size += 32  # Approximate common special chars

        # Minimum pool size if no variety
        if pool_size == 0:
            pool_size = 10  # Assume digits only

        return self.length * math.log2(pool_size)

    def check_common_password(self, common_passwords: Set[str]) -> bool:
        """Check if password is in the list of common weak passwords."""
        return self.password.lower() in common_passwords

    def calculate_security_score(self, common_passwords: Set[str]) -> int:
        """
        Calculate a security score from 0 to 100.
        Higher score = stronger password.
        """
        if self.length == 0:
            return 0

        score = 0

        # Length contribution (max 40 points)
        if self.length >= 16:
            score += 40
        elif self.length >= 12:
            score += 32
        elif self.length >= 10:
            score += 25
        elif self.length >= 8:
            score += 15
        else:
            score += max(0, self.length * 2)

        # Character variety (max 40 points)
        variety_points = 0
        if self.has_uppercase():
            variety_points += 10
        if self.has_lowercase():
            variety_points += 10
        if self.has_numbers():
            variety_points += 10
        if self.has_special_chars():
            variety_points += 10
        score += variety_points

        # Penalties
        if self.has_repeated_patterns():
            score -= 15
        if self.has_sequential_patterns():
            score -= 20
        if self.check_common_password(common_passwords):
            score -= 30

        # Entropy bonus (max 20 points)
        entropy = self.calculate_entropy()
        if entropy > 80:
            score += 20
        elif entropy > 60:
            score += 15
        elif entropy > 40:
            score += 10
        elif entropy > 25:
            score += 5

        return max(0, min(100, score))

    def get_strength_category(self, score: int) -> str:
        """Return strength category based on score."""
        if score >= 90:
            return "Very Strong"
        elif score >= 75:
            return "Strong"
        elif score >= 55:
            return "Moderate"
        elif score >= 35:
            return "Weak"
        else:
            return "Very Weak"

    def estimate_crack_time(self, entropy: float) -> str:
        """
        Estimate time to crack using brute force.
        Assumes 1 trillion guesses per second (high-end offline attack).
        """
        if entropy < 1:
            return "Instant"

        # 10^12 guesses per second
        guesses_per_second = 1_000_000_000_000
        seconds = (2 ** entropy) / guesses_per_second

        if seconds < 60:
            return f"{seconds:.1f} seconds"
        elif seconds < 3600:
            return f"{seconds / 60:.1f} minutes"
        elif seconds < 86400:
            return f"{seconds / 3600:.1f} hours"
        elif seconds < 31536000:  # 1 year
            return f"{seconds / 86400:.1f} days"
        else:
            years = seconds / 31536000
            if years > 1_000_000:
                return "Millions of years"
            elif years > 1000:
                return f"{int(years / 1000)}K+ years"
            else:
                return f"{int(years)} years"


class ReportGenerator:
    """Generates professional audit reports."""

    @staticmethod
    def print_header():
        """Print tool header."""
        print("=" * 70)
        print(" " * 15 + "WI-FI PASSWORD SECURITY AUDITOR")
        print("=" * 70)
        print("Educational tool for password strength assessment\n")

    @staticmethod
    def generate_report(analyzer: PasswordAnalyzer,
                       score: int,
                       category: str,
                       entropy: float,
                       crack_time: str,
                       is_common: bool,
                       common_file: str) -> None:
        """Generate and display the complete audit report."""
        print(f"{'PASSWORD AUDIT REPORT':^70}")
        print("-" * 70)

        # Basic info
        print(f"{'Password Length':<25}: {analyzer.length} characters")
        print(f"{'Entropy':<25}: {entropy:.2f} bits")
        print(f"{'Security Score':<25}: {score}/100")
        print(f"{'Strength Category':<25}: {category}")
        print("-" * 70)

        # Character composition
        print("\nCharacter Composition:")
        print(f"  Uppercase (A-Z)     : {'✓' if analyzer.has_uppercase() else '✗'}")
        print(f"  Lowercase (a-z)     : {'✓' if analyzer.has_lowercase() else '✗'}")
        print(f"  Numbers (0-9)       : {'✓' if analyzer.has_numbers() else '✗'}")
        print(f"  Special Characters  : {'✓' if analyzer.has_special_chars() else '✗'}")

        # Detected issues
        print("\nDetected Issues:")
        issues = []
        if analyzer.has_repeated_patterns():
            issues.append("• Repeated character patterns (e.g., 'aaa')")
        if analyzer.has_sequential_patterns():
            issues.append("• Sequential patterns (e.g., '123' or 'abc')")
        if is_common:
            issues.append(f"• Common/weak password (found in {common_file})")
        if analyzer.length < 12:
            issues.append("• Password is too short (< 12 characters)")

        if issues:
            for issue in issues:
                print(issue)
        else:
            print("  No major issues detected ✓")

        # Crack time
        print(f"\nEstimated Brute-Force Resistance: {crack_time}")

        # Recommendations
        print("\nRecommendations:")
        recommendations = ReportGenerator.get_recommendations(analyzer, score)
        for rec in recommendations:
            print(f"  • {rec}")

        print("\n" + "=" * 70)
        print("Tip: Use a password manager and enable WPA3 encryption on your router.")

    @staticmethod
    def get_recommendations(analyzer: PasswordAnalyzer, score: int) -> List[str]:
        """Generate tailored recommendations."""
        recs = []

        if analyzer.length < 16:
            recs.append("Increase password length to at least 16 characters")

        if not (analyzer.has_uppercase() and analyzer.has_lowercase()):
            recs.append("Use both uppercase and lowercase letters")

        if not analyzer.has_numbers():
            recs.append("Include at least one number")

        if not analyzer.has_special_chars():
            recs.append("Include special characters (!@#$%^&*)")

        if analyzer.has_repeated_patterns() or analyzer.has_sequential_patterns():
            recs.append("Avoid repeated or sequential characters")

        if score < 70:
            recs.append("Consider using a passphrase (multiple random words)")

        recs.append("Change your Wi-Fi password regularly")
        recs.append("Use unique passwords for different services")

        return recs[:6]  # Limit to top recommendations


def load_common_passwords(file_path: str) -> Set[str]:
    """Load common weak passwords from file."""
    common = set()
    if not os.path.exists(file_path):
        print(f"Warning: {file_path} not found. Common password check disabled.")
        return common

    try:
        with open(file_path, 'r', encoding='utf-8') as f:
            for line in f:
                pwd = line.strip().lower()
                if pwd and not pwd.startswith('#'):
                    common.add(pwd)
    except Exception as e:
        print(f"Warning: Could not load common passwords: {e}")

    return common


def main():
    """Main entry point for the CLI application."""
    parser = argparse.ArgumentParser(
        description="Wi-Fi Password Security Auditor - Educational password strength tool",
        formatter_class=argparse.RawDescriptionHelpFormatter
    )
    parser.add_argument(
        '-p', '--password',
        type=str,
        help='Wi-Fi password to analyze (recommended to use interactively)'
    )
    parser.add_argument(
        '--common-file',
        default='common_passwords.txt',
        help='Path to common passwords dictionary (default: common_passwords.txt)'
    )
    parser.add_argument(
        '--no-banner',
        action='store_true',
        help='Hide header banner'
    )

    args = parser.parse_args()

    if not args.no_banner:
        ReportGenerator.print_header()

    # Get password
    password = args.password
    if not password:
        try:
            password = input("Enter your Wi-Fi password: ").strip()
            if not password:
                print("Error: Password cannot be empty.")
                sys.exit(1)
        except KeyboardInterrupt:
            print("\nAnalysis cancelled by user.")
            sys.exit(0)

    # Security note for input
    print("\nNote: Your password is processed only in memory and not stored.")

    try:
        # Initialize analyzer
        analyzer = PasswordAnalyzer(password)

        # Load common passwords
        common_passwords = load_common_passwords(args.common_file)

        # Perform analysis
        entropy = analyzer.calculate_entropy()
        score = analyzer.calculate_security_score(common_passwords)
        category = analyzer.get_strength_category(score)
        is_common = analyzer.check_common_password(common_passwords)
        crack_time = analyzer.estimate_crack_time(entropy)

        # Generate report
        ReportGenerator.generate_report(
            analyzer=analyzer,
            score=score,
            category=category,
            entropy=entropy,
            crack_time=crack_time,
            is_common=is_common,
            common_file=args.common_file
        )

    except Exception as e:
        print(f"Error during analysis: {e}")
        sys.exit(1)


if __name__ == "__main__":
    main()