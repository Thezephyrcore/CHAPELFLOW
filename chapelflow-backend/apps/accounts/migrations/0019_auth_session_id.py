from django.db import migrations, models


class Migration(migrations.Migration):
    dependencies = [("accounts", "0018_restore_registration_accounts")]
    operations = [
        migrations.AddField(
            model_name="user",
            name="auth_session_id",
            field=models.UUIDField(blank=True, editable=False, null=True),
        ),
    ]
