from django import forms

from .models import Ticket


class TicketForm(forms.ModelForm):
    class Meta:
        model = Ticket
        fields = ['title', 'description', 'priority']
        widgets = {
            'title': forms.TextInput(attrs={'placeholder': 'Brief summary of the issue'}),
            'description': forms.Textarea(
                attrs={'rows': 5, 'placeholder': 'Describe the issue in detail'}
            ),
        }
