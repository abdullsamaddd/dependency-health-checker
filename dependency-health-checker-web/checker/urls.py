from django.urls import path

from . import views

app_name = "checker"

urlpatterns = [
    path("", views.home, name="home"),
    path("report/<int:pk>/", views.report, name="report"),
    path("report/<int:pk>/export.json", views.export_json, name="export"),
    path("history/", views.history, name="history"),
]
