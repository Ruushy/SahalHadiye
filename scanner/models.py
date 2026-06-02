from django.db import models


class ScanHistory(models.Model):
    target = models.CharField(max_length=500)
    generated_guide = models.TextField()
    created_at = models.DateTimeField(auto_now_add=True)

    def __str__(self):
        return f"{self.target} - {self.created_at.strftime('%Y-%m-%d %H:%M')}"
