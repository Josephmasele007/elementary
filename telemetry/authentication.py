from rest_framework import authentication, exceptions
from django.utils import timezone
from .models import User

class BearerAuthentication(authentication.BaseAuthentication):
    keyword = 'Bearer'

    def authenticate(self, request):
        auth_header = authentication.get_authorization_header(request).split()
        if not auth_header or auth_header[0].lower() != self.keyword.lower().encode():
            return None

        if len(auth_header) != 2:
            raise exceptions.AuthenticationFailed('Invalid token header.')

        token = auth_header[1].decode()
        try:
            user = User.objects.get(token=token)
        except User.DoesNotExist:
            raise exceptions.AuthenticationFailed('Invalid token.')

        if user.token_expiration and user.token_expiration < timezone.now():
            raise exceptions.AuthenticationFailed('Token has expired.')

        return (user, None)
