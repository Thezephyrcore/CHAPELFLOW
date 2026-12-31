from django.db import migrations, models
from django.db.models.functions import Upper


class Migration(migrations.Migration):
    dependencies = [("accounts", "0019_auth_session_id")]
    operations = [
        migrations.AddField(model_name="user", name="verification_pending", field=models.BooleanField(default=False, editable=False)),
        migrations.AddField(model_name="user", name="verification_email_due_at", field=models.DateTimeField(blank=True, db_index=True, editable=False, null=True)),
        migrations.AddIndex(model_name="user", index=models.Index(Upper("email"), name="acct_email_upper_idx")),
    ]
