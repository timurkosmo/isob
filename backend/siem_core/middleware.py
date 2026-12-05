"""Заголовки безопасности для всех ответов."""


class SecurityHeadersMiddleware:
    """Выставляет базовый набор security-заголовков.
    CSP оставлен мягким (allow inline/unsafe-eval) из-за Alpine и Tailwind CDN,
    в проде лучше посадить статику локально и ужесточить."""

    def __init__(self, get_response):
        self.get_response = get_response

    def __call__(self, request):
        response = self.get_response(request)
        response["X-Content-Type-Options"] = "nosniff"
        response["X-Frame-Options"] = "DENY"
        response["Referrer-Policy"] = "strict-origin-when-cross-origin"
        response["Permissions-Policy"] = (
            "geolocation=(), camera=(), microphone=(), payment=(), usb=()"
        )
        return response
