def notifications(request):
    user = getattr(request, "user", None)
    if user is None or not user.is_authenticated:
        return {}
    qs = user.notifications.all()
    return {
        "unread_notifications": qs.filter(is_read=False)[:6],
        "unread_notification_count": qs.filter(is_read=False).count(),
    }
