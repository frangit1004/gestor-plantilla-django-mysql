from django.urls import path
from rest_framework_simplejwt.views import TokenObtainPairView, TokenRefreshView
from . import views
from drf_spectacular.views import SpectacularAPIView, SpectacularSwaggerView

urlpatterns = [
    path('api/schema/', SpectacularAPIView.as_view(), name='schema'),
path('api/docs/', SpectacularSwaggerView.as_view(url_name='schema'), name='swagger-ui'),
    # ENDPOINTS JWT (OBTENER, RENOVAR Y REVOCAR)
    path('api/token/', TokenObtainPairView.as_view(), name='token_obtain_pair'),
    path('api/token/refresh/', TokenRefreshView.as_view(), name='token_refresh'),
    path('api/token/logout/', views.TokenLogoutAPIView.as_view(), name='api_logout'),

    # ENDPOINTS API REST JUGADORES
    path('api/jugadores/', views.JugadoresAPIView.as_view(), name='api_jugadores'),
    path('api/jugadores/<int:jugador_id>/', views.JugadorDetalleAPIView.as_view(), name='api_jugador_detalle'),

    # AUTENTICACIÓN WEB (CON JWT EN SESIÓN)
    path('login/', views.login_web, name='login'),
    path('logout/', views.logout_web, name='logout'),

    # RUTAS INTERFAZ WEB (CRUD)
    path('', views.inicio, name='inicio'),
    path('plantilla/', views.lista_jugadores, name='lista_jugadores'),
    path('crear/', views.crear_jugador, name='crear_jugador'),
    path('editar/<int:jugador_id>/', views.editar_jugador, name='editar_jugador'),
    path('eliminar/<int:jugador_id>/', views.eliminar_jugador, name='eliminar_jugador'),
]