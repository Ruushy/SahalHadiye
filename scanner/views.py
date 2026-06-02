import json
from django.shortcuts import render
from django.http import JsonResponse
from django.views.decorators.csrf import csrf_exempt
from .models import ScanHistory
from .services.llm_service import generate_guide


def index(request):
    return render(request, 'scanner/index.html')


@csrf_exempt
def generate_guide_view(request):
    if request.method == 'POST':
        try:
            data = json.loads(request.body)
        except json.JSONDecodeError:
            data = request.POST

        target = data.get('target', '').strip()
        if not target:
            return JsonResponse({'error': 'Target URL/IP is required.'}, status=400)

        guide = generate_guide(target)

        ScanHistory.objects.create(
            target=target,
            generated_guide=guide
        )

        return JsonResponse({'guide': guide})

    return JsonResponse({'error': 'Invalid request method.'}, status=405)
