"use client";

import * as React from "react";

import { KeyRoundIcon, PencilIcon, PlusIcon, Trash2Icon, UsersIcon } from "lucide-react";
import { toast } from "sonner";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent } from "@/components/ui/card";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Switch } from "@/components/ui/switch";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { useUltraTranslations } from "@/i18n/use-ultra-translations";
import { api } from "@/lib/api";
import { auth } from "@/lib/auth";
import type { SecurityRole, SecurityUser } from "@/lib/types";

const ROLE_TONE: Record<SecurityRole, string> = {
  admin: "border-violet-400 text-violet-700",
  security_admin: "border-sky-400 text-sky-700",
  security_operator: "border-cyan-400 text-cyan-700",
  approver: "border-amber-400 text-amber-700",
  operator: "border-emerald-400 text-emerald-700",
  auditor: "border-slate-400 text-slate-700",
  viewer: "border-slate-300 text-slate-600",
};

export default function UsersPage() {
  const t = useUltraTranslations("usersPage");
  const me = auth.getCurrentUser();
  const [users, setUsers] = React.useState<SecurityUser[]>([]);
  const [roles, setRoles] = React.useState<SecurityRole[]>([]);
  const [loading, setLoading] = React.useState(true);
  const [createOpen, setCreateOpen] = React.useState(false);
  const [editing, setEditing] = React.useState<SecurityUser | null>(null);
  const [resetUser, setResetUser] = React.useState<SecurityUser | null>(null);
  const [username, setUsername] = React.useState("");
  const [password, setPassword] = React.useState("");
  const [role, setRole] = React.useState<SecurityRole>("viewer");
  const [saving, setSaving] = React.useState(false);

  const load = React.useCallback(async () => {
    try {
      const data = await api.securityUsers();
      setUsers(data.users);
      setRoles(data.roles);
    } catch (e) {
      toast.error((e as Error).message);
    } finally {
      setLoading(false);
    }
  }, []);

  React.useEffect(() => {
    if (me?.role === "admin") {
      void load();
      return;
    }
    setLoading(false);
  }, [load, me?.role]);

  function openCreate() {
    setUsername("");
    setPassword("");
    setRole("viewer");
    setCreateOpen(true);
  }

  async function create() {
    if (!username.trim() || password.length < 8) return;
    setSaving(true);
    try {
      await api.createSecurityUser({ username: username.trim(), password, role });
      toast.success(t("created"));
      setCreateOpen(false);
      void load();
    } catch (e) {
      toast.error((e as Error).message);
    } finally {
      setSaving(false);
    }
  }

  async function toggle(u: SecurityUser) {
    try {
      await api.updateSecurityUser(u.id, { role: u.role, enabled: !u.enabled });
      void load();
    } catch (e) {
      toast.error((e as Error).message);
    }
  }

  async function saveRole(u: SecurityUser, next: SecurityRole) {
    try {
      await api.updateSecurityUser(u.id, { role: next, enabled: u.enabled });
      toast.success(t("updated"));
      setEditing(null);
      void load();
    } catch (e) {
      toast.error((e as Error).message);
    }
  }

  async function resetPassword() {
    if (!resetUser || password.length < 8) return;
    setSaving(true);
    try {
      await api.resetSecurityUserPassword(resetUser.id, password);
      toast.success(t("passwordReset"));
      setResetUser(null);
      setPassword("");
    } catch (e) {
      toast.error((e as Error).message);
    } finally {
      setSaving(false);
    }
  }

  async function remove(u: SecurityUser) {
    if (!window.confirm(t("deleteConfirm", { name: u.username }))) return;
    try {
      await api.deleteSecurityUser(u.id);
      toast.success(t("deleted"));
      void load();
    } catch (e) {
      toast.error((e as Error).message);
    }
  }

  const canManage = me?.role === "admin";

  return (
    <div className="flex flex-1 flex-col gap-5 p-6">
      <div className="flex items-center gap-2.5">
        <UsersIcon className="h-5 w-5 shrink-0" />
        <div>
          <h1 className="text-lg font-semibold leading-tight">{t("title")}</h1>
          <p className="text-sm text-muted-foreground mt-0.5">{t("subtitle")}</p>
        </div>
      </div>

      <div className="flex items-center justify-between gap-3">
        <p className="text-xs text-muted-foreground">{t("intro")}</p>
        <Button onClick={openCreate} size="sm" className="shrink-0" disabled={!canManage}>
          <PlusIcon className="h-4 w-4" />
          {t("add")}
        </Button>
      </div>

      <Card>
        <CardContent className="p-0">
          {loading ? (
            <p className="p-6 text-sm text-muted-foreground">{t("loading")}</p>
          ) : (
            <Table>
              <TableHeader>
                <TableRow className="hover:bg-transparent">
                  <TableHead>{t("colUser")}</TableHead>
                  <TableHead className="w-[180px]">{t("colRole")}</TableHead>
                  <TableHead className="w-[110px]">{t("colEnabled")}</TableHead>
                  <TableHead className="w-[170px]">{t("colCreated")}</TableHead>
                  <TableHead className="w-[110px]" />
                </TableRow>
              </TableHeader>
              <TableBody>
                <TableRow>
                  <TableCell className="font-medium">
                    ARTEX{" "}
                    <Badge variant="secondary" className="ml-2 text-[10px]">
                      {t("builtin")}
                    </Badge>
                  </TableCell>
                  <TableCell>
                    <Badge variant="outline" className={ROLE_TONE.admin}>
                      {t("role.admin")}
                    </Badge>
                  </TableCell>
                  <TableCell>
                    <Switch checked disabled />
                  </TableCell>
                  <TableCell className="text-xs text-muted-foreground">—</TableCell>
                  <TableCell />
                </TableRow>
                {users.map((u) => (
                  <TableRow key={u.id}>
                    <TableCell className="font-medium">{u.username}</TableCell>
                    <TableCell>
                      <Badge variant="outline" className={ROLE_TONE[u.role]}>
                        {t(`role.${u.role}`)}
                      </Badge>
                    </TableCell>
                    <TableCell>
                      <Switch checked={u.enabled} onCheckedChange={() => void toggle(u)} disabled={!canManage} />
                    </TableCell>
                    <TableCell className="text-xs text-muted-foreground">
                      {new Date(u.created_at).toLocaleString()}
                    </TableCell>
                    <TableCell>
                      <div className="flex items-center justify-end gap-0.5">
                        <Button
                          size="icon"
                          variant="ghost"
                          className="h-7 w-7"
                          onClick={() => setEditing(u)}
                          disabled={!canManage}
                        >
                          <PencilIcon className="h-3.5 w-3.5" />
                        </Button>
                        <Button
                          size="icon"
                          variant="ghost"
                          className="h-7 w-7"
                          onClick={() => {
                            setResetUser(u);
                            setPassword("");
                          }}
                          disabled={!canManage}
                        >
                          <KeyRoundIcon className="h-3.5 w-3.5" />
                        </Button>
                        <Button
                          size="icon"
                          variant="ghost"
                          className="h-7 w-7 text-destructive hover:text-destructive"
                          onClick={() => void remove(u)}
                          disabled={!canManage}
                        >
                          <Trash2Icon className="h-3.5 w-3.5" />
                        </Button>
                      </div>
                    </TableCell>
                  </TableRow>
                ))}
              </TableBody>
            </Table>
          )}
        </CardContent>
      </Card>

      {!canManage && <p className="text-xs text-muted-foreground">{t("adminOnly")}</p>}

      <Dialog open={createOpen} onOpenChange={setCreateOpen}>
        <DialogContent className="sm:max-w-md">
          <DialogHeader>
            <DialogTitle>{t("createTitle")}</DialogTitle>
            <DialogDescription>{t("createDesc")}</DialogDescription>
          </DialogHeader>
          <div className="space-y-3">
            <div className="space-y-1.5">
              <Label>{t("username")}</Label>
              <Input value={username} onChange={(e) => setUsername(e.target.value)} placeholder="soc-analyst" />
            </div>
            <div className="space-y-1.5">
              <Label>{t("password")}</Label>
              <Input type="password" value={password} onChange={(e) => setPassword(e.target.value)} />
            </div>
            <div className="space-y-1.5">
              <Label>{t("roleLabel")}</Label>
              <Select value={role} onValueChange={(v) => setRole(v as SecurityRole)}>
                <SelectTrigger>
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  {roles.map((r) => (
                    <SelectItem key={r} value={r}>
                      {t(`role.${r}`)}
                    </SelectItem>
                  ))}
                </SelectContent>
              </Select>
            </div>
          </div>
          <DialogFooter>
            <Button variant="ghost" onClick={() => setCreateOpen(false)}>
              {t("cancel")}
            </Button>
            <Button onClick={() => void create()} disabled={saving || !username.trim() || password.length < 8}>
              {saving ? t("saving") : t("save")}
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>

      <Dialog open={editing !== null} onOpenChange={(v) => !v && setEditing(null)}>
        <DialogContent className="sm:max-w-md">
          <DialogHeader>
            <DialogTitle>{t("editTitle", { name: editing?.username ?? "" })}</DialogTitle>
            <DialogDescription>{t("editDesc")}</DialogDescription>
          </DialogHeader>
          {editing && (
            <div className="space-y-1.5">
              <Label>{t("roleLabel")}</Label>
              <Select value={editing.role} onValueChange={(v) => setEditing({ ...editing, role: v as SecurityRole })}>
                <SelectTrigger>
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  {roles.map((r) => (
                    <SelectItem key={r} value={r}>
                      {t(`role.${r}`)}
                    </SelectItem>
                  ))}
                </SelectContent>
              </Select>
            </div>
          )}
          <DialogFooter>
            <Button variant="ghost" onClick={() => setEditing(null)}>
              {t("cancel")}
            </Button>
            <Button onClick={() => editing && void saveRole(editing, editing.role)}>{t("save")}</Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>

      <Dialog open={resetUser !== null} onOpenChange={(v) => !v && setResetUser(null)}>
        <DialogContent className="sm:max-w-md">
          <DialogHeader>
            <DialogTitle>{t("resetTitle", { name: resetUser?.username ?? "" })}</DialogTitle>
            <DialogDescription>{t("resetDesc")}</DialogDescription>
          </DialogHeader>
          <div className="space-y-1.5">
            <Label>{t("newPassword")}</Label>
            <Input type="password" value={password} onChange={(e) => setPassword(e.target.value)} />
          </div>
          <DialogFooter>
            <Button variant="ghost" onClick={() => setResetUser(null)}>
              {t("cancel")}
            </Button>
            <Button onClick={() => void resetPassword()} disabled={saving || password.length < 8}>
              {saving ? t("saving") : t("reset")}
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>
    </div>
  );
}
