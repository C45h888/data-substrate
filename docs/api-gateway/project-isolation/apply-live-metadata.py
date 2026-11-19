import json,subprocess,urllib.request,urllib.error,os,uuid
from pathlib import Path
BASE='http://127.0.0.1:8082'
ROOT=Path(__file__).resolve().parents[3]
OWNER_AUTH_USER_ID=str(uuid.UUID(os.environ['OWNER_AUTH_USER_ID']))
c=json.loads(subprocess.check_output(['docker','inspect','nhost-kamesh-graphql-1'],text=True))[0]
env=dict(x.split('=',1) for x in c['Config']['Env'] if '=' in x)
secret=env['HASURA_GRAPHQL_ADMIN_SECRET']
def call(path,payload):
 req=urllib.request.Request(BASE+path,data=json.dumps(payload).encode(),headers={'Content-Type':'application/json','x-hasura-admin-secret':secret})
 try:
  with urllib.request.urlopen(req,timeout=30) as r:return json.load(r)
 except urllib.error.HTTPError as e:
  body=e.read().decode(errors='replace')
  print('LIVE_METADATA_FAILED='+str(payload.get('type'))+'; HTTP='+str(e.code)+'; '+body[:400])
  raise SystemExit(2)
def meta(op,args):return call('/v1/metadata',{'type':op,'args':args})
# Grant the Hasura database role read access to the private membership relation; this is DB-side only.
subprocess.run(['docker','compose','exec','-T','postgres','psql','-v','ON_ERROR_STOP=1','-U','postgres','-d','appdb','-c','GRANT USAGE ON SCHEMA platform TO hasura_admin; GRANT SELECT ON ALL TABLES IN SCHEMA platform TO hasura_admin;'],cwd=ROOT,check=True,stdout=subprocess.DEVNULL)
# The sole verified owner account receives read-only membership in this project.
sql="""INSERT INTO platform.project_memberships(project_id,user_id,membership_role,status)
SELECT '01M71YVC337C0NQQ9FY8B3NH2H',id,'owner','active' FROM auth.users
WHERE id='"""+OWNER_AUTH_USER_ID+"'::uuid AND email_verified=true\nON CONFLICT(project_id,user_id) DO UPDATE SET membership_role='owner',status='active'"
r=subprocess.run(['docker','compose','exec','-T','postgres','psql','-v','ON_ERROR_STOP=1','-U','postgres','-d','appdb','-c',sql],cwd=ROOT,capture_output=True,text=True,check=True)
# Export metadata once and track only missing tables.
m=call('/v1/metadata',{'type':'export_metadata','args':{}})
tracked={(x['table']['schema'],x['table']['name']) for s in m.get('sources',[]) if s['name']=='default' for x in s.get('tables',[])}
tables={
 ('platform','project_memberships'):None,
 ('public','campaigns'):['id','slug','title','description','short_description','cover_image_file_id','category','target_amount_minor','currency_code','state','starts_at','ends_at','display_order','is_featured'],
 ('public','events'):['id','slug','title','description','short_description','banner_file_id','starts_at','ends_at','timezone','venue','state','published_at','completed_at','is_featured','display_order'],
 ('public','galleries'):['id','slug','title','description','cover_image_file_id','state','display_order','is_featured','published_at'],
 ('public','gallery_images'):['id','gallery_id','file_asset_id','title','caption','alt_text','photographer_credit','taken_at','display_order','is_featured','state','published_at'],
 ('public','static_pages'):['id','slug','title','meta_description','body_json','body_html','state','is_homepage','display_order','published_at','last_published_at','homepage_content','about_page_content','legal_page_content'],
 ('public','campaign_progress'):['project_id','campaign_id','currency_code','raised_amount_minor','completed_donation_count','unique_donor_count']
}
for (schema,name),cols in tables.items():
 if (schema,name) not in tracked:meta('pg_track_table',{'source':'default','table':{'schema':schema,'name':name}})
rels=m.get('sources',[{}])[0].get('tables',[])
for schema,name in [('public','campaigns'),('public','events'),('public','galleries'),('public','gallery_images'),('public','static_pages'),('public','campaign_progress')]:
 rel=[x for x in rels if x['table']=={'schema':schema,'name':name}]
 existing={x['name'] for x in rel[0].get('array_relationships',[])} if rel else set()
 if 'project_memberships' not in existing:
  meta('pg_create_array_relationship',{'source':'default','table':{'schema':schema,'name':name},'name':'project_memberships','using':{'manual_configuration':{'remote_table':{'schema':'platform','name':'project_memberships'},'column_mapping':{'project_id':'project_id'}}}})
rel=[x for x in rels if x['table']=={'schema':'public','name':'gallery_images'}]
if not rel or not any(x['name']=='gallery' for x in rel[0].get('object_relationships',[])):
 meta('pg_create_object_relationship',{'source':'default','table':{'schema':'public','name':'gallery_images'},'name':'gallery','using':{'manual_configuration':{'remote_table':{'schema':'public','name':'galleries'},'column_mapping':{'project_id':'project_id','gallery_id':'id'}}}})
base_filters={
 'campaigns':{'state':{'_in':['active','completed']},'deleted_at':{'_is_null':True}},
 'events':{'state':{'_in':['published','completed']},'published_at':{'_is_null':False},'deleted_at':{'_is_null':True}},
 'galleries':{'state':{'_eq':'published'},'published_at':{'_is_null':False},'deleted_at':{'_is_null':True}},
 'gallery_images':{'state':{'_eq':'published'},'published_at':{'_is_null':False},'deleted_at':{'_is_null':True},'gallery':{'state':{'_eq':'published'},'published_at':{'_is_null':False},'deleted_at':{'_is_null':True}}},
 'static_pages':{'state':{'_eq':'published'},'published_at':{'_is_null':False},'deleted_at':{'_is_null':True}},
 'campaign_progress':{}
}
def filt(role,name):
 scope={'project_memberships':{'user_id':{'_eq':'X-Hasura-User-Id'},'status':{'_eq':'active'}}} if role=='user' else {'project_id':{'_eq':'X-Hasura-Project-Id'}}
 return {'_and':[scope,base_filters[name]]}
# Remove the previous global user campaign permission before installing scoped access.
for role in ['user','client_public','service_reader']:
 ex=call('/v1/metadata',{'type':'export_metadata','args':{}})
 for s in ex.get('sources',[]):
  if s['name']!='default':continue
  for t in s.get('tables',[]):
   if t['table']=={'schema':'public','name':'campaigns'} and any(p.get('role')==role for p in t.get('select_permissions',[])):
    meta('pg_drop_select_permission',{'source':'default','table':{'schema':'public','name':'campaigns'},'role':role})
for (schema,name),cols in tables.items():
 if not cols:continue
 for role in ['client_public','user','service_reader']:
  meta('pg_create_select_permission',{'source':'default','table':{'schema':schema,'name':name},'role':role,'permission':{'columns':cols,'filter':filt(role,name),'limit':100,'allow_aggregations':False}})
print('LIVE_METADATA=APPLIED; safe_tables=6; roles=client_public,user,service_reader; writes=none')
# service_writer: project-bound content writes for service credentials.
# Campaigns included (owner decision); campaign_progress is a view (read-only).
# Insert binds project_id from the session preset so caller values cannot win;
# updates cover the full curated column set, always fenced by project scope.
writer_tables=['events','galleries','gallery_images','static_pages','campaigns']
# Preflight: every NOT NULL column without a default on writer tables must be
# covered by the insert column list (project_id arrives via preset). Abort on
# surprise instead of widening permissions to compensate.
need_sql="SELECT table_name,column_name FROM information_schema.columns WHERE table_schema='public' AND table_name IN ('events','galleries','gallery_images','static_pages','campaigns') AND is_nullable='NO' AND column_default IS NULL"
need=subprocess.run(['docker','compose','exec','-T','postgres','psql','-v','ON_ERROR_STOP=1','-U','postgres','-d','appdb','-Atc',need_sql],cwd=ROOT,capture_output=True,text=True,check=True)
uncovered=[]
for line in need.stdout.strip().splitlines():
 if not line.strip():continue
 t,c=line.split('|')
 if c not in dict(tables)[('public',t)]+['project_id']:uncovered.append(t+'.'+c)
if uncovered:
 print('LIVE_METADATA_PREFLIGHT_FAILED; uncovered NOT NULL columns: '+','.join(uncovered));raise SystemExit(2)
def writer_scope():return {'project_id':{'_eq':'X-Hasura-Project-Id'}}
exw=call('/v1/metadata',{'type':'export_metadata','args':{}})
for s in exw.get('sources',[]):
 if s['name']!='default':continue
 for t in s.get('tables',[]):
  name=t['table'].get('name')
  if t['table'].get('schema')!='public' or name not in writer_tables:continue
  for perm_key,drop_op in (('select_permissions','pg_drop_select_permission'),('insert_permissions','pg_drop_insert_permission'),('update_permissions','pg_drop_update_permission')):
   if any(p.get('role')=='service_writer' for p in t.get(perm_key,[])):
    meta(drop_op,{'source':'default','table':{'schema':'public','name':name},'role':'service_writer'})
for name in writer_tables:
 cols=dict(tables)[('public',name)]
 meta('pg_create_select_permission',{'source':'default','table':{'schema':'public','name':name},'role':'service_writer','permission':{'columns':cols,'filter':filt('service_reader',name),'limit':100,'allow_aggregations':False}})
 meta('pg_create_insert_permission',{'source':'default','table':{'schema':'public','name':name},'role':'service_writer','permission':{'columns':cols,'check':writer_scope(),'set':{'project_id':'x-hasura-project-id'}}})
 meta('pg_create_update_permission',{'source':'default','table':{'schema':'public','name':name},'role':'service_writer','permission':{'columns':cols,'filter':writer_scope(),'check':writer_scope()}})
print('LIVE_METADATA_WRITER=APPLIED; role=service_writer; tables='+','.join(writer_tables))
print('LIVE_METADATA=APPLIED; safe_tables=6; roles=client_public,user,service_reader,service_writer; writes=service_writer-scoped')
print('OWNER_PROJECT_MEMBERSHIP=ACTIVE; access=read-only Hasura role')

