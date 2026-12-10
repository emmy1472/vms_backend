from django.contrib.auth.password_validation import validate_password
from django.db import transaction
from rest_framework import serializers
from rest_framework_simplejwt.serializers import TokenObtainPairSerializer

from employee.models import EmployeeProfile

from .models import User


def user_summary(user: User) -> dict:
    profile = getattr(user, "employeeprofile", None)
    return {
        "id": user.id,
        "username": user.username,
        "email": user.email,
        "role": user.role,
        "display_name": user.display_name,
        "must_change_password": user.must_change_password,
        "is_demo": user.is_demo,
        "staff_id": profile.staff_id if profile else None,
    }


class LoginSerializer(TokenObtainPairSerializer):
    @classmethod
    def get_token(cls, user):
        token = super().get_token(user)
        token["role"] = user.role
        return token

    def validate(self, attrs):
        data = super().validate(attrs)
        data["user"] = user_summary(self.user)
        return data


class ChangePasswordSerializer(serializers.Serializer):
    current_password = serializers.CharField(write_only=True)
    new_password = serializers.CharField(write_only=True)

    def validate(self, attrs):
        user = self.context["request"].user
        if not user.check_password(attrs["current_password"]):
            raise serializers.ValidationError({"current_password": "That isn't your current password."})
        validate_password(attrs["new_password"], user=user)
        return attrs


class ResetPasswordSerializer(serializers.Serializer):
    email = serializers.EmailField()
    otp = serializers.RegexField(r"^\d{6}$")
    new_password = serializers.CharField(write_only=True)


class StaffSerializer(serializers.ModelSerializer):
    """Admin view of an account, with the employee profile flattened in."""

    full_name = serializers.CharField(write_only=True, required=False, allow_blank=True)
    department = serializers.CharField(write_only=True, required=False, allow_blank=True)
    position = serializers.CharField(write_only=True, required=False, allow_blank=True)
    staff_id = serializers.CharField(write_only=True, required=False, allow_blank=True)
    phone = serializers.CharField(write_only=True, required=False, allow_blank=True)
    profile = serializers.SerializerMethodField()
    display_name = serializers.CharField(read_only=True)

    class Meta:
        model = User
        fields = ["id", "username", "email", "first_name", "last_name", "role", "is_active", "must_change_password",
                  "is_demo", "date_joined", "last_login", "display_name", "profile",
                  "full_name", "department", "position", "staff_id", "phone"]
        read_only_fields = ["is_active", "must_change_password", "is_demo", "date_joined", "last_login"]

    def get_profile(self, user):
        profile = getattr(user, "employeeprofile", None)
        return profile.card() if profile else None

    PROFILE_FIELDS = ("full_name", "department", "position", "staff_id", "phone")

    def validate(self, attrs):
        role = attrs.get("role", getattr(self.instance, "role", None))
        if role == "employee" and not self.instance:
            missing = [f for f in ("full_name", "department", "position", "staff_id") if not attrs.get(f)]
            if missing:
                raise serializers.ValidationError({f: "Required for employees." for f in missing})
        staff_id = attrs.get("staff_id")
        if staff_id:
            clash = EmployeeProfile.objects.filter(staff_id__iexact=staff_id)
            if self.instance:
                clash = clash.exclude(user=self.instance)
            if clash.exists():
                raise serializers.ValidationError({"staff_id": "Another employee already has this staff ID."})
        return attrs

    @transaction.atomic
    def create(self, validated):
        profile_data = {f: validated.pop(f, "") for f in self.PROFILE_FIELDS}
        password = validated.pop("password")
        user = User(**validated, must_change_password=True)
        if not user.first_name and profile_data["full_name"]:
            user.first_name, _, user.last_name = profile_data["full_name"].partition(" ")
        user.set_password(password)
        user.save()
        if user.role == "employee":
            EmployeeProfile.objects.create(user=user, **profile_data)
        return user

    @transaction.atomic
    def update(self, user, validated):
        profile_data = {f: validated.pop(f) for f in self.PROFILE_FIELDS if f in validated}
        user = super().update(user, validated)
        profile = getattr(user, "employeeprofile", None)
        if profile and profile_data:
            for k, v in profile_data.items():
                setattr(profile, k, v)
            profile.save()
        return user
