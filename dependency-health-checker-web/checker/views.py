from django.http import JsonResponse
from django.shortcuts import get_object_or_404, redirect, render

from .analyzer import analyze_dependencies, save_analysis
from .forms import ManifestForm
from .models import Analysis


def home(request):
    if request.method == "POST":
        form = ManifestForm(request.POST, request.FILES)
        if form.is_valid():
            cd = form.cleaned_data
            results = analyze_dependencies(cd["dependencies"], use_github=cd["check_github"])
            if all(r.status == "ERROR" for r in results):
                form.add_error(None, "Couldn't reach PyPI / npm just now. Check your internet connection and try again.")
            else:
                analysis = save_analysis(results, cd["source_type"], cd["source_name"],
                                         cd["include_dev"], cd["check_github"])
                return redirect("checker:report", pk=analysis.pk)
    else:
        form = ManifestForm()
    return render(request, "checker/home.html", {"form": form, "recent": Analysis.objects.all()[:5]})


def report(request, pk):
    analysis = get_object_or_404(Analysis, pk=pk)
    return render(request, "checker/report.html", {
        "analysis": analysis, "results": analysis.ordered_results,
    })


def export_json(request, pk):
    analysis = get_object_or_404(Analysis, pk=pk)
    return JsonResponse({
        "source": analysis.source_name, "analyzed_at": analysis.created_at.isoformat(),
        "overall_score": analysis.overall_score, "suggestions": analysis.suggestions,
        "warnings": analysis.warnings,
        "dependencies": [r.to_dict() for r in analysis.ordered_results],
    }, json_dumps_params={"indent": 2})


def history(request):
    return render(request, "checker/history.html", {"analyses": Analysis.objects.all()[:200]})
