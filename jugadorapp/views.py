from functools import wraps

from django.contrib.auth import login as auth_login, logout as auth_logout
from django.contrib.auth.forms import AuthenticationForm
from django.shortcuts import get_object_or_404, render, redirect
from django.urls import reverse

from rest_framework import status
from rest_framework.authentication import BaseAuthentication, SessionAuthentication
from rest_framework.exceptions import AuthenticationFailed
from rest_framework.permissions import IsAuthenticated
from rest_framework.response import Response
from rest_framework.views import APIView

from rest_framework_simplejwt.authentication import JWTAuthentication
from rest_framework_simplejwt.exceptions import TokenError
from rest_framework_simplejwt.serializers import TokenRefreshSerializer
from rest_framework_simplejwt.tokens import AccessToken, RefreshToken

from .models import Jugador
from .forms import JugadorAPIForm, JugadorForm


# =========================================================
# DECORADOR @wraps: PROTECCIÓN Y RENOVACIÓN AUTOMÁTICA JWT
# =========================================================

def sesion_web_requerida(vista):
    """
    Comprueba que exista una sesión web con JWT válido.
    Renueva el Access Token automáticamente usando el Refresh Token si expiró.
    """
    @wraps(vista)
    def funcion(request, *args, **kwargs):
        access = request.session.get('access')
        refresh = request.session.get('refresh')

        if not access or not refresh:
            request.session.flush()
            return redirect('login')

        try:
            AccessToken(access)
        except TokenError:
            try:
                serializer = TokenRefreshSerializer(data={'refresh': refresh})
                serializer.is_valid(raise_exception=True)
                nuevos_tokens = serializer.validated_data

                request.session['access'] = nuevos_tokens['access']
                if 'refresh' in nuevos_tokens:
                    request.session['refresh'] = nuevos_tokens['refresh']
            except Exception:
                request.session.flush()
                return redirect('login')

        return vista(request, *args, **kwargs)

    return funcion


# =========================================================
# AUTENTICACIÓN JWT DESDE LA SESIÓN WEB (PARA LA API)
# =========================================================

class SessionJWTAuthentication(BaseAuthentication):
    def authenticate(self, request):
        access = request.session.get('access')
        refresh = request.session.get('refresh')

        if not access and not refresh:
            return None

        if not access or not refresh:
            request.session.flush()
            raise AuthenticationFailed('Sesión expirada. Inicia sesión nuevamente.')

        SessionAuthentication().enforce_csrf(request)
        jwt_auth = JWTAuthentication()

        try:
            validated_token = jwt_auth.get_validated_token(access)
        except TokenError:
            try:
                serializer = TokenRefreshSerializer(data={'refresh': refresh})
                serializer.is_valid(raise_exception=True)
                nuevos_tokens = serializer.validated_data

                request.session['access'] = nuevos_tokens['access']
                if 'refresh' in nuevos_tokens:
                    request.session['refresh'] = nuevos_tokens['refresh']

                validated_token = jwt_auth.get_validated_token(request.session['access'])
            except Exception:
                request.session.flush()
                raise AuthenticationFailed('Tu sesión ha expirado. Inicia sesión nuevamente.')

        try:
            usuario = jwt_auth.get_user(validated_token)
            if not usuario.is_active:
                request.session.flush()
                raise AuthenticationFailed('Usuario desactivado.')
        except AuthenticationFailed:
            request.session.flush()
            raise

        return (usuario, validated_token)


# =========================================================
# LOGIN Y LOGOUT WEB CON JWT + BLACKLIST
# =========================================================

def login_web(request):
    if request.session.get('access') and request.session.get('refresh'):
        return redirect('lista_jugadores')

    if request.method == 'POST':
        form = AuthenticationForm(request, data=request.POST)
        if form.is_valid():
            usuario = form.get_user()
            refresh = RefreshToken.for_user(usuario)

            request.session.flush()
            auth_login(request, usuario)

            request.session['access'] = str(refresh.access_token)
            request.session['refresh'] = str(refresh)
            request.session['usuario'] = usuario.username
            request.session.set_expiry(1800)

            next_url = request.POST.get('next') or 'lista_jugadores'
            return redirect(next_url)
    else:
        form = AuthenticationForm()

    return render(request, 'jugadorapp/login.html', {'form': form})


def logout_web(request):
    if request.method == 'POST':
        refresh = request.session.get('refresh')
        if refresh:
            try:
                token = RefreshToken(refresh)
                token.blacklist()
            except TokenError:
                pass
        auth_logout(request)
        request.session.flush()
    return redirect('login')


# =========================================================
# VISTAS INTERFAZ WEB PROTEGIDAS CON @sesion_web_requerida
# =========================================================

def inicio(request):
    return render(request, 'jugadorapp/inicio.html')


@sesion_web_requerida
def lista_jugadores(request):
    jugadores = Jugador.objects.all().order_by('id')
    return render(request, 'jugadorapp/lista_jugadores.html', {'jugadores': jugadores})


@sesion_web_requerida
def crear_jugador(request):
    if request.method == 'POST':
        form = JugadorForm(request.POST)
        if form.is_valid():
            form.save()
            return redirect('lista_jugadores')
    else:
        form = JugadorForm()
    return render(request, 'jugadorapp/crear_jugador.html', {'form': form})


@sesion_web_requerida
def editar_jugador(request, jugador_id):
    jugador = get_object_or_404(Jugador, id=jugador_id)
    if request.method == 'POST':
        form = JugadorForm(request.POST, instance=jugador)
        if form.is_valid():
            form.save()
            return redirect('lista_jugadores')
    else:
        form = JugadorForm(instance=jugador)
    return render(request, 'jugadorapp/editar_jugador.html', {'form': form, 'jugador': jugador})


@sesion_web_requerida
def eliminar_jugador(request, jugador_id):
    jugador = get_object_or_404(Jugador, id=jugador_id)
    if request.method == 'POST':
        jugador.delete()
        return redirect('lista_jugadores')
    return render(request, 'jugadorapp/eliminar_jugador.html', {'jugador': jugador})


# =========================================================
# ENDPOINTS API REST PROTEGIDOS CON JWT (BEARER Y SESIÓN)
# =========================================================

def jugador_a_json(jugador):
    return {
        'id': jugador.pk,
        'nombre': jugador.nombre,
        'apellido': jugador.apellido,
        'edad': jugador.edad,
        'posicion': jugador.posicion,
    }


class JugadoresAPIView(APIView):
    authentication_classes = [JWTAuthentication, SessionJWTAuthentication]
    permission_classes = [IsAuthenticated]

    def get(self, request):
        jugadores = Jugador.objects.order_by('id')
        return Response([jugador_a_json(j) for j in jugadores], status=status.HTTP_200_OK)

    def post(self, request):
        datos = request.data
        if not isinstance(datos, dict):
            return Response(
                {'error': 'El cuerpo de la solicitud debe ser un objeto JSON válido.'},
                status=status.HTTP_400_BAD_REQUEST,
            )

        form = JugadorAPIForm(datos)
        if not form.is_valid():
            return Response(
                {'error': 'Datos inválidos', 'detalles': form.errors},
                status=status.HTTP_400_BAD_REQUEST
            )

        jugador = form.save()
        respuesta = jugador_a_json(jugador)
        respuesta['mensaje'] = 'Jugador creado correctamente'
        return Response(
            respuesta,
            status=status.HTTP_201_CREATED,
            headers={'Location': reverse('api_jugador_detalle', args=[jugador.pk])},
        )


class JugadorDetalleAPIView(APIView):
    authentication_classes = [JWTAuthentication, SessionJWTAuthentication]
    permission_classes = [IsAuthenticated]

    def obtener_jugador(self, jugador_id):
        try:
            return Jugador.objects.get(pk=jugador_id)
        except Jugador.DoesNotExist:
            return None

    def get(self, request, jugador_id):
        jugador = self.obtener_jugador(jugador_id)
        if jugador is None:
            return Response(
                {'error': f'El jugador con ID {jugador_id} no existe.'},
                status=status.HTTP_404_NOT_FOUND
            )
        return Response(jugador_a_json(jugador), status=status.HTTP_200_OK)

    def put(self, request, jugador_id):
        jugador = self.obtener_jugador(jugador_id)
        if jugador is None:
            return Response(
                {'error': f'El jugador con ID {jugador_id} no existe.'},
                status=status.HTTP_404_NOT_FOUND
            )

        datos = request.data
        if not isinstance(datos, dict):
            return Response(
                {'error': 'El cuerpo de la solicitud debe ser un objeto JSON válido.'},
                status=status.HTTP_400_BAD_REQUEST,
            )

        form = JugadorAPIForm(datos, instance=jugador)
        if not form.is_valid():
            return Response(
                {'error': 'Datos inválidos', 'detalles': form.errors},
                status=status.HTTP_400_BAD_REQUEST
            )

        jugador = form.save()
        respuesta = jugador_a_json(jugador)
        respuesta['mensaje'] = 'Jugador actualizado correctamente'
        return Response(respuesta, status=status.HTTP_200_OK)

    def delete(self, request, jugador_id):
        jugador = self.obtener_jugador(jugador_id)
        if jugador is None:
            return Response(
                {'error': f'El jugador con ID {jugador_id} no existe.'},
                status=status.HTTP_404_NOT_FOUND
            )

        jugador.delete()
        return Response(
            {'mensaje': f'Jugador con ID {jugador_id} eliminado correctamente.'},
            status=status.HTTP_200_OK
        )


class TokenLogoutAPIView(APIView):
    authentication_classes = [JWTAuthentication, SessionJWTAuthentication]
    permission_classes = [IsAuthenticated]

    def post(self, request):
        refresh_token = request.data.get('refresh') or request.session.get('refresh')
        if not refresh_token:
            return Response(
                {'error': 'Debes enviar el refresh token para cerrar sesión.'},
                status=status.HTTP_400_BAD_REQUEST
            )

        try:
            token = RefreshToken(refresh_token)
            token.blacklist()
            return Response(
                {'mensaje': 'Sesión cerrada y Refresh Token revocado correctamente.'},
                status=status.HTTP_200_OK
            )
        except TokenError:
            return Response(
                {'error': 'El Refresh Token es inválido o ya fue revocado.'},
                status=status.HTTP_400_BAD_REQUEST
            )