from django.contrib import admin

from .models import Analysis, DependencyResult


class DependencyResultInline(admin.TabularInline):
    model = DependencyResult
    extra = 0
    fields = ("name", "ecosystem", "checked_version", "maintenance", "score", "status")
    readonly_fields = fields
    can_delete = False


@admin.register(Analysis)
class AnalysisAdmin(admin.ModelAdmin):
    list_display = ("id", "source_name", "source_type", "overall_score", "dependency_count",
                    "abandoned_count", "vulnerable_count", "created_at")
    list_filter = ("source_type", "created_at")
    inlines = [DependencyResultInline]


@admin.register(DependencyResult)
class DependencyResultAdmin(admin.ModelAdmin):
    list_display = ("name", "ecosystem", "status", "score", "analysis")
    list_filter = ("ecosystem", "status")
    search_fields = ("name",)
